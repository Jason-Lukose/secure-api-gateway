import type { Metadata } from "next";
import { Suspense } from "react";
import { Loading } from "@/components/ui";
import { Routes } from "@/components/routes";

export const metadata: Metadata = { title: "Routes" };

export default function Page() {
  return <Suspense fallback={<Loading />}><Routes /></Suspense>;
}
