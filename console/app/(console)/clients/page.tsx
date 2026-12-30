import type { Metadata } from "next";
import { Suspense } from "react";
import { Loading } from "@/components/ui";
import { Clients } from "@/components/clients";

export const metadata: Metadata = { title: "Clients" };

export default function Page() {
  return <Suspense fallback={<Loading />}><Clients /></Suspense>;
}
