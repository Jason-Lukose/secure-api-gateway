import type { Metadata } from "next";
import { Suspense } from "react";
import { Loading } from "@/components/ui";
import { Audit } from "@/components/audit";

export const metadata: Metadata = { title: "Audit log" };

export default function Page() {
  return <Suspense fallback={<Loading />}><Audit /></Suspense>;
}
