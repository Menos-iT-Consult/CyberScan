import ConsoleLayout from "../dashboard/layout";

export default function DocsPage() {
  const apiUrl = process.env.NEXT_PUBLIC_API_URL ?? (process.env.NODE_ENV === "development" ? "http://localhost:4000" : "/api");
  return <ConsoleLayout><div className="min-w-0 p-4 sm:p-6"><header className="mb-4"><h1 className="text-lg font-semibold">API reference</h1><p className="text-xs text-gray-500">Live OpenAPI 3.1 specification</p></header>{apiUrl ? <iframe title="CyberScan API documentation" src={`${apiUrl}/docs`} className="h-[calc(100dvh-10rem)] min-h-[32rem] w-full rounded-lg border border-line bg-panel"/> : <p role="status" className="rounded-lg border border-line bg-panel p-5 text-sm text-gray-400">API documentation is temporarily unavailable.</p>}</div></ConsoleLayout>;
}
