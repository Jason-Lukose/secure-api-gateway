import type { Metadata } from "next";
import { Suspense } from "react";
import { Loading } from "@/components/ui";
import { Overview } from "@/components/overview";

export const metadata: Metadata = { title: "Overview" };

export default function Page() {
  return <Suspense fallback={<Loading />}><Overview /></Suspense>;
}
