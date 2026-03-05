import { beforeEach, describe, expect, it } from "vitest";
import type { ScanRequest } from "../types";
import { mockBackend } from "./mockBackend";

const defaultRequest: ScanRequest = {
  mode: "unknown_initial",
  value_type: "i32",
  value: null,
  page: 0,
  page_size: 100
};

describe("mock backend", () => {
  beforeEach(() => {
    mockBackend.__resetForTests();
  });

  it("attaches process and performs first scan", async () => {
    const processes = await mockBackend.listProcesses();
    expect(processes.length).toBeGreaterThan(0);

    await mockBackend.attachProcess(processes[0].pid);
    const page = await mockBackend.firstScan(defaultRequest);
    expect(page.total).toBeGreaterThan(1000);
    expect(page.rows.length).toBeGreaterThan(0);
  });

  it("supports changed next scan and write", async () => {
    const processes = await mockBackend.listProcesses();
    await mockBackend.attachProcess(processes[0].pid);

    const first = await mockBackend.firstScan(defaultRequest);
    const changed = await mockBackend.nextScan({
      ...defaultRequest,
      mode: "changed"
    });

    expect(changed.total).toBeLessThan(first.total);

    const row = changed.rows[0];
    const writeResult = await mockBackend.writeMemory({
      address: row.address,
      value_type: "i32",
      value: "991"
    });
    expect(writeResult.status).toBe("ok");
    const updated = await mockBackend.getScanResults(0, 20);
    expect(updated.rows.some((entry) => entry.address === row.address)).toBe(true);
  });

  it("updates existing watch alias and type", async () => {
    const processes = await mockBackend.listProcesses();
    await mockBackend.attachProcess(processes[0].pid);
    const first = await mockBackend.firstScan(defaultRequest);
    const target = first.rows[0];

    await mockBackend.addWatch({
      address: target.address,
      value_type: "i32",
      value: target.value,
      alias: "before",
      frozen: false
    });
    const updated = await mockBackend.updateWatch({
      address: target.address,
      value_type: "i16",
      value: "77",
      alias: "after"
    });

    expect(updated.alias).toBe("after");
    expect(updated.value_type).toBe("i16");
  });

  it("supports between + undo scan flow", async () => {
    const processes = await mockBackend.listProcesses();
    await mockBackend.attachProcess(processes[0].pid);

    const first = await mockBackend.firstScan(defaultRequest);
    const narrowed = await mockBackend.nextScan({
      ...defaultRequest,
      mode: "between",
      value: "-500",
      secondary_value: "500"
    });

    expect(narrowed.total).toBeLessThanOrEqual(first.total);

    const restored = await mockBackend.undoScan();
    expect(restored.total).toBe(first.total);
  });

  it("supports pointer scan + revalidate flow", async () => {
    const processes = await mockBackend.listProcesses();
    await mockBackend.attachProcess(processes[0].pid);

    const target = 0x10000000 + 2048 * 8;
    const pointers = await mockBackend.pointerScan({
      target_address: target,
      max_depth: 2,
      max_offset: 0,
      max_results: 200
    });
    expect(pointers.total).toBeGreaterThan(0);
    expect(
      pointers.rows.some((row) => row.depth === 1 || row.depth === 2)
    ).toBe(true);

    const refreshed = await mockBackend.revalidatePointerScan();
    expect(refreshed.total).toBe(pointers.total);
  });

  it("recovers from write errors and accepts a later valid write", async () => {
    const processes = await mockBackend.listProcesses();
    await mockBackend.attachProcess(processes[0].pid);
    const first = await mockBackend.firstScan(defaultRequest);
    const target = first.rows[0];

    const invalid = await mockBackend.writeMemory({
      address: target.address,
      value_type: "i32",
      value: "bad-value"
    });
    expect(invalid.status).toBe("error");
    expect(invalid.error_kind).toBe("INVALID_VALUE");

    const valid = await mockBackend.writeMemory({
      address: target.address,
      value_type: "i32",
      value: "321"
    });
    expect(valid.status).toBe("ok");
  });

  it("saves and opens watch tables by path without re-scanning", async () => {
    const processes = await mockBackend.listProcesses();
    await mockBackend.attachProcess(processes[0].pid);
    const first = await mockBackend.firstScan(defaultRequest);
    const target = first.rows[0];

    await mockBackend.addWatch({
      address: target.address,
      value_type: "i32",
      value: target.value,
      alias: "coins",
      frozen: false
    });

    const path = "tables/session-a.memtable.json";
    const savedPath = await mockBackend.saveWatchTable(path);
    expect(savedPath).toBe(path);

    await mockBackend.removeWatch(target.address);
    expect((await mockBackend.listWatch()).length).toBe(0);

    const restored = await mockBackend.loadWatchTable(path);
    expect(restored.length).toBe(1);
    expect(restored[0].alias).toBe("coins");

    const live = await mockBackend.listWatch();
    expect(live.length).toBe(1);
    expect(live[0].address).toBe(target.address);
  });

  it("normalizes CT save paths and enforces .ct extension on CE imports", async () => {
    const processes = await mockBackend.listProcesses();
    await mockBackend.attachProcess(processes[0].pid);
    const first = await mockBackend.firstScan(defaultRequest);
    const target = first.rows[0];

    await mockBackend.addWatch({
      address: target.address,
      value_type: "i32",
      value: target.value,
      alias: "coins",
      frozen: false
    });

    const savedPath = await mockBackend.saveCheatEngineTable("tables/session-legacy");
    expect(savedPath).toBe("tables/session-legacy.ct");

    await expect(mockBackend.loadCheatEngineTable("tables/session-legacy")).rejects.toThrow(
      /requires a \.ct file/i
    );

    const imported = await mockBackend.loadCheatEngineTable("tables/session-legacy.ct");
    expect(imported.imported).toBe(1);
    expect(imported.skipped).toBe(0);
  });

  it("injects next CT import warnings once for UI warning flow tests", async () => {
    const processes = await mockBackend.listProcesses();
    await mockBackend.attachProcess(processes[0].pid);
    const first = await mockBackend.firstScan(defaultRequest);
    const target = first.rows[0];

    await mockBackend.addWatch({
      address: target.address,
      value_type: "i32",
      value: target.value,
      alias: "coins",
      frozen: false
    });
    await mockBackend.saveCheatEngineTable("tables/session-a.ct");

    mockBackend.__setNextCtImportWarningsForTests(["warning-a"]);
    const firstImport = await mockBackend.loadCheatEngineTable("tables/session-a.ct");
    expect(firstImport.warnings).toEqual(["warning-a"]);

    const secondImport = await mockBackend.loadCheatEngineTable("tables/session-a.ct");
    expect(secondImport.warnings).toEqual([]);
  });
});
