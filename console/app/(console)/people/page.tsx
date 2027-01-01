import type { Metadata } from "next";
import { Suspense } from "react";
import { Loading } from "@/components/ui";
import { People } from "@/components/people";

export const metadata: Metadata = { title: "People" };

export default function Page() {
  return <Suspense fallback={<Loading />}><People /></Suspense>;
}
