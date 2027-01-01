"use client";
import { useSearchParams } from "next/navigation";

export function SignInError() {
  const error = useSearchParams().get("error");
  if (!error) return null;
  return (
    <div className="note bad" role="alert" style={{ marginBottom: 20 }}>
      {error === "not_invited"
        ? <p>This account has no access. Ask your gateway&apos;s operator to invite the email address you signed in with, or sign in with another account.</p>
        : <p>Sign-in did not work. Try again. If it keeps failing, tell your gateway&apos;s operator.</p>}
    </div>
  );
}
