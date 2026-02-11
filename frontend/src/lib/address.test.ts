import { describe, expect, it } from "vitest";
import { parseAddressInput, parseOptionalScanRange } from "./address";

describe("address parsing", () => {
  it("parses empty input as null", () => {
    expect(parseAddressInput("")).toBeNull();
  });

  it("parses decimal and hex addresses", () => {
    expect(parseAddressInput("1234")).toBe(1234);
    expect(parseAddressInput("0x4D2")).toBe(1234);
  });

  it("rejects invalid addresses", () => {
    expect(() => parseAddressInput("-1")).toThrow(/negative/i);
    expect(() => parseAddressInput("xyz")).toThrow(/invalid address format/i);
  });
});

describe("scan range parsing", () => {
  it("returns empty object when range is omitted", () => {
    expect(parseOptionalScanRange("", "")).toEqual({});
  });

  it("returns range when both values are valid", () => {
    expect(parseOptionalScanRange("0x1000", "0x2000")).toEqual({
      start_address: 0x1000,
      end_address: 0x2000
    });
  });

  it("rejects partial and invalid ranges", () => {
    expect(() => parseOptionalScanRange("0x1000", "")).toThrow(/both start and end/i);
    expect(() => parseOptionalScanRange("0x2000", "0x1000")).toThrow(/invalid/i);
  });
});
