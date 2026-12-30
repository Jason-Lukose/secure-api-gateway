-- Token bucket. Runs as one atomic step, so gateway instances cannot race.
-- KEYS[1] bucket key. ARGV[1] per_minute, ARGV[2] burst.
-- Returns {allowed, whole tokens left, microseconds until one token}.
--
-- One token is 60,000,000 units (the microseconds in a minute), so each
-- microsecond refills exactly per_minute units. Everything is a whole number:
-- nothing is rounded between calls, so the rate cannot drift.
-- take() in bucket.go is the same arithmetic.
local per_minute = tonumber(ARGV[1])
local token = 60000000
local capacity = tonumber(ARGV[2]) * token

-- Redis's clock, so gateway clocks do not matter.
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000000 + tonumber(t[2])

local saved = redis.call('HMGET', KEYS[1], 'level', 'at')
local level = tonumber(saved[1]) or capacity
local at = tonumber(saved[2]) or now

-- The limit may have shrunk since the level was saved.
level = math.min(level, capacity)
-- The clock can step back after a failover.
local elapsed = math.max(now - at, 0)
-- Compare before multiplying, to stay within exact integers (below 2^53).
if elapsed >= math.ceil((capacity - level) / per_minute) then
  level = capacity
else
  level = level + elapsed * per_minute
end

local allowed, wait = 0, 0
if level >= token then
  allowed = 1
  level = level - token
else
  -- A denied request takes nothing.
  wait = math.ceil((token - level) / per_minute)
end

redis.call('HSET', KEYS[1], 'level', level, 'at', now)
-- A full bucket is the same as no bucket, so let the key expire then.
redis.call('PEXPIRE', KEYS[1], math.max(math.ceil((capacity - level) / per_minute / 1000), 1))

return {allowed, math.floor(level / token), wait}
