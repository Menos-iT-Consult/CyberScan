declare module "pompelmi" {
  export const Verdict: {
    readonly Clean: unique symbol;
    readonly Malicious: unique symbol;
    readonly ScanError: unique symbol;
  };

  export function scan(
    filePath: string,
    options?: { host?: string; port?: number; timeout?: number; retries?: number },
  ): Promise<typeof Verdict[keyof typeof Verdict]>;
}
