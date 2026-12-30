import type { Metadata } from "next";
import { Suspense } from "react";
import { SignInError } from "@/components/signin";

export const metadata: Metadata = { title: "Sign in" };

export default function SignIn() {
  return (
    <div className="gate">
      <div className="gate-side"><p>Traffic, routes, clients, and webhooks of your company&apos;s API gateway.</p></div>
      <main className="gate-main">
        <h1>API gateway console</h1>
        <p className="quiet">Sign in with your work account. You need an invitation.</p>
        <Suspense><SignInError /></Suspense>
        {/* A plain link: this address belongs to the server, not to these pages. */}
        <a className="btn primary" href="/auth/login">Sign in</a>
      </main>
    </div>
  );
}
