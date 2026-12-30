import Link from "next/link";

export default function NotFound() {
  return (
    <main>
      <h1>This page does not exist</h1>
      <p className="quiet">The address may be old or mistyped.</p>
      <p><Link href="/">Go to the overview</Link></p>
    </main>
  );
}
