import type { Metadata } from "next";
import { Suspense } from "react";
import { Loading } from "@/components/ui";
import { Webhooks } from "@/components/webhooks";

export const metadata: Metadata = { title: "Webhooks" };

export default function Page() {
  return <Suspense fallback={<Loading />}><Webhooks /></Suspense>;
}
