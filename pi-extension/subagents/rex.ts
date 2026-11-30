import { execFile, execFileSync } from "node:child_process";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const blockIdPattern = /^block:[0-9a-f-]+$/i;
const rexOptions = { encoding: "utf8", timeout: 12_000 } as const;

export function rexCallerBlock(): string | undefined {
  const block = process.env.REX_BLOCK;
  return block && blockIdPattern.test(block) ? block : undefined;
}

function rexArgs(args: string[]): string[] {
  const server = process.env.REX_SERVER;
  if (!server) throw new Error("REX_SERVER not set; run pi inside a Rex terminal block");
  return ["--autostart=false", "--server", server, "--color=never", ...args];
}

function rex(args: string[]): string {
  return execFileSync("rex", rexArgs(args), rexOptions);
}

export function parseRexSplitBlock(output: string): string {
  const result = JSON.parse(output);
  const block: unknown = result?.block_ids?.[0];
  if (typeof block !== "string" || !blockIdPattern.test(block)) {
    throw new Error("Rex split did not return a block ID");
  }
  return block;
}

export function createRexSplit(
  label: string,
  direction: "left" | "right" | "up" | "down",
  anchor = rexCallerBlock(),
  scriptPath?: string,
): string {
  if (!anchor) throw new Error("REX_BLOCK not set; run pi inside a Rex terminal block");
  const placement = { left: "left", right: "right", up: "above", down: "below" }[direction];
  const args = [
    "split", "--block", anchor, "--split", placement, "--focus=false", "--json",
    "--cwd", process.cwd(), `--label=${label}`,
  ];
  // Launch directly rather than typing into a shell that may not be ready.
  // Preserve the block after exit so the watcher can read the exit sentinel.
  if (scriptPath) args.push("--interactive", "--keep-open", "--", "bash", scriptPath);
  return parseRexSplitBlock(rex(args));
}

export function renameRexCaller(label: string): void {
  const block = rexCallerBlock();
  if (!block) throw new Error("REX_BLOCK not set");
  rex(["block", "rename", "--", block, label]);
}

export function sendRexCommand(block: string, command: string): void {
  rex(["send", "--block", block, "--", command]);
  rex(["send-key", "--block", block, "enter"]);
}

export function sendRexEscape(block: string): void {
  // Send the raw byte, matching the other backends even in enhanced keyboard modes.
  rex(["send", "--block", block, "--", "\u001b"]);
}

function captureArgs(block: string): string[] {
  return ["capture", "--block", block, "--trim", "--unwrap"];
}

// Rex can emit up to ~64 MiB of scrollback; the Node default (1 MiB) is too small.
const captureOptions = { ...rexOptions, maxBuffer: 128 * 1024 * 1024 };

export function captureRex(block: string): string {
  return execFileSync("rex", rexArgs(captureArgs(block)), captureOptions);
}

export async function captureRexAsync(block: string): Promise<string> {
  return (await execFileAsync("rex", rexArgs(captureArgs(block)), captureOptions)).stdout;
}

export async function readRexExitCode(block: string): Promise<number | null> {
  const args = rexArgs(["block", "call", "--block", block, "process"]);
  const { stdout } = await execFileAsync("rex", args, rexOptions);
  const code: unknown = JSON.parse(stdout)?.last_exit?.exit_code;
  return typeof code === "number" ? code : null;
}

export function closeRexBlock(block: string): void {
  rex(["block", "close", block]);
}
