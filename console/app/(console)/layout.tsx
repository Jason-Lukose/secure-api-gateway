import { type ReactNode, Suspense } from "react";
import { Shell } from "@/components/shell";
import { Loading } from "@/components/ui";

export default function ConsoleLayout({ children }: { children: ReactNode }) {
  return <Suspense fallback={<Loading />}><Shell>{children}</Shell></Suspense>;
}
