const MAX_SAFE_ADDRESS = BigInt(Number.MAX_SAFE_INTEGER);

function normalizeNumericAddress(input: string): bigint {
  const value = input.trim();
  if (value.length === 0) {
    throw new Error("Address cannot be empty.");
  }

  if (!/^(-?)(0x[0-9a-fA-F]+|\d+)$/.test(value)) {
    throw new Error(`Invalid address format: ${input}`);
  }

  try {
    return BigInt(value);
  } catch {
    throw new Error(`Invalid address format: ${input}`);
  }
}

export function parseAddressInput(input: string): number | null {
  const trimmed = input.trim();
  if (!trimmed) {
    return null;
  }

  const parsed = normalizeNumericAddress(trimmed);
  if (parsed < 0n) {
    throw new Error("Address cannot be negative.");
  }
  if (parsed > MAX_SAFE_ADDRESS) {
    throw new Error("Address exceeds max safe integer supported by UI.");
  }
  return Number(parsed);
}

export function parseOptionalScanRange(
  startAddressInput: string,
  endAddressInput: string
): Pick<{ start_address: number; end_address: number }, "start_address" | "end_address"> | {} {
  const start = parseAddressInput(startAddressInput);
  const end = parseAddressInput(endAddressInput);

  if (start === null && end === null) {
    return {};
  }
  if (start === null || end === null) {
    throw new Error("Define both start and end address to use custom scan range.");
  }
  if (start >= end) {
    throw new Error("Scan range is invalid: start_address must be lower than end_address.");
  }

  return {
    start_address: start,
    end_address: end
  };
}
