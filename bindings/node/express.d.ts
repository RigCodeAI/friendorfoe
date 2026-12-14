import type { Detector } from './index'

export declare function checkedJson(
  detector: Detector,
  identity: (locals: Record<string, unknown>) => Record<string, string> | null,
  handler: (input: {
    principalId: string
    body?: Buffer
    query: string
    params: Record<string, string>
    signal: AbortSignal
  }) => unknown,
  options?: { limit?: number, report?: (phase: string, reason: string) => void },
): (req: any, res: any, next: (error?: unknown) => void) => Promise<void>
