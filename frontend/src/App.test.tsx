import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import App from "./App";

describe("App shell", () => {
  it("renders core sections", async () => {
    render(<App />);

    expect(screen.getByText(/MemEngine/i)).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: /Scanner/i })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: /Scan Results/i })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: /Watch List/i })).toBeInTheDocument();

    await waitFor(() => {
      expect(screen.getByRole("button", { name: /Open Process/i })).toBeInTheDocument();
    });
  });

  it("supports keyboard-only main flow (attach -> first scan -> add watch -> freeze)", async () => {
    const user = userEvent.setup();
    render(<App />);

    const openProcess = await screen.findByRole("button", { name: /Open Process/i });
    openProcess.focus();
    await user.keyboard("{Enter}");

    await screen.findByRole("heading", { name: /Select Process/i });
    const processRows = await screen.findAllByRole("button", { name: /PID/i });
    processRows[0].focus();
    await user.keyboard("{Enter}");

    const attach = screen.getByRole("button", { name: /^Attach$/i });
    attach.focus();
    await user.keyboard("{Enter}");

    await waitFor(() => {
      expect(screen.getByText(/Process attached/i)).toBeInTheDocument();
    });

    const scanValueInput = screen.getByPlaceholderText(/required for exact/i);
    scanValueInput.focus();
    await user.keyboard("-96665");

    const firstScan = screen.getByRole("button", { name: /First Scan/i });
    firstScan.focus();
    await user.keyboard("{Enter}");

    await waitFor(() => {
      expect(screen.getByText(/First scan completed/i)).toBeInTheDocument();
    });

    const addToWatchButtons = await screen.findAllByTitle("Add to watch list");
    addToWatchButtons[0].focus();
    await user.keyboard("{Enter}");

    await waitFor(() => {
      expect(screen.queryByText(/No watch entries/i)).not.toBeInTheDocument();
    });

    const freezeButtons = await screen.findAllByTitle("Freeze");
    freezeButtons[0].focus();
    await user.keyboard("{Enter}");

    await waitFor(() => {
      expect(screen.getByText(/Freeze toggled/i)).toBeInTheDocument();
    });
  });

  it("saves and reloads watch table from toolbar actions", async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(await screen.findByRole("button", { name: /Open Process/i }));
    await screen.findByRole("heading", { name: /Select Process/i });
    const processRows = await screen.findAllByRole("button", { name: /PID/i });
    await user.click(processRows[0]);
    await user.click(screen.getByRole("button", { name: /^Attach$/i }));

    await waitFor(() => {
      expect(screen.getByText(/Process attached/i)).toBeInTheDocument();
    });

    const scanValueInput = screen.getByPlaceholderText(/required for exact/i);
    await user.clear(scanValueInput);
    await user.type(scanValueInput, "-96665");

    await user.click(screen.getByRole("button", { name: /First Scan/i }));
    await waitFor(() => {
      expect(screen.getByText(/First scan completed/i)).toBeInTheDocument();
    });

    const addToWatchButtons = await screen.findAllByTitle("Add to watch list");
    await user.click(addToWatchButtons[0]);

    await waitFor(() => {
      expect(screen.queryByText(/No watch entries/i)).not.toBeInTheDocument();
    });

    await user.click(screen.getByRole("button", { name: /Save Table/i }));
    await waitFor(() => {
      expect(screen.getByText(/Table saved:/i)).toBeInTheDocument();
    });
    expect(screen.getByTitle("mock://watch-table/default.memtable.json")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Load Table/i }));
    await waitFor(() => {
      expect(screen.getByText(/Table loaded:/i)).toBeInTheDocument();
    });
    expect(screen.queryByText(/No watch entries/i)).not.toBeInTheDocument();
  }, 15000);

  it("writes watch values without scan and avoids false no-scan warning", async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(await screen.findByRole("button", { name: /Open Process/i }));
    await screen.findByRole("heading", { name: /Select Process/i });
    const processRows = await screen.findAllByRole("button", { name: /PID/i });
    await user.click(processRows[0]);
    await user.click(screen.getByRole("button", { name: /^Attach$/i }));

    await waitFor(() => {
      expect(screen.getByText(/Process attached/i)).toBeInTheDocument();
    });

    await user.type(screen.getByPlaceholderText(/Address \(hex\)/i), "0x10000000");
    await user.type(screen.getByPlaceholderText(/Value \(optional\)/i), "777");
    await user.click(screen.getByRole("button", { name: /Add Address Manually/i }));

    await waitFor(() => {
      expect(screen.queryByText(/No watch entries/i)).not.toBeInTheDocument();
    });

    await user.click((await screen.findAllByTitle("Write value to memory"))[0]);

    await waitFor(() => {
      expect(screen.getByText(/Write applied successfully/i)).toBeInTheDocument();
    });
    expect(screen.queryByText(/No active scan exists/i)).not.toBeInTheDocument();
  });

  it("shows active project name and autosaves alias edits to loaded/saved table", async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(await screen.findByRole("button", { name: /Open Process/i }));
    await screen.findByRole("heading", { name: /Select Process/i });
    const processRows = await screen.findAllByRole("button", { name: /PID/i });
    await user.click(processRows[0]);
    await user.click(screen.getByRole("button", { name: /^Attach$/i }));

    await waitFor(() => {
      expect(screen.getByText(/Process attached/i)).toBeInTheDocument();
    });

    expect(screen.queryByTitle("mock://watch-table/default.memtable.json")).not.toBeInTheDocument();

    await user.type(screen.getByPlaceholderText(/Address \(hex\)/i), "0x10000000");
    await user.type(screen.getByPlaceholderText(/Value \(optional\)/i), "777");
    await user.click(screen.getByRole("button", { name: /Add Address Manually/i }));

    await waitFor(() => {
      expect(screen.queryByText(/No watch entries/i)).not.toBeInTheDocument();
    });

    await user.click(screen.getByRole("button", { name: /Save Table/i }));
    await waitFor(() => {
      expect(screen.getByText(/Table saved:/i)).toBeInTheDocument();
    });
    expect(screen.getByTitle("mock://watch-table/default.memtable.json")).toBeInTheDocument();

    const getWatchAliasInput = () => {
      const input = screen
        .getAllByPlaceholderText(/alias/i)
        .find((element) => (element as HTMLInputElement).placeholder === "alias");
      if (!input) {
        throw new Error("Watch alias input not found");
      }
      return input as HTMLInputElement;
    };

    const aliasInput = getWatchAliasInput();
    await user.clear(aliasInput);
    await user.type(aliasInput, "cash-slot");
    await user.click((await screen.findAllByTitle("Save alias/type changes"))[0]);
    await waitFor(() => {
      expect(screen.getByText(/Watch saved/i)).toBeInTheDocument();
    });

    await user.clear(getWatchAliasInput());
    await user.type(getWatchAliasInput(), "tmp-local-only");

    await user.click(screen.getByRole("button", { name: /Load Table/i }));
    await waitFor(() => {
      expect(screen.getByText(/Table loaded:/i)).toBeInTheDocument();
    });
    expect(getWatchAliasInput().value).toBe("cash-slot");
    expect(screen.getByTitle("mock://watch-table/default.memtable.json")).toBeInTheDocument();
  });

  it("clears active project label when detaching process", async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(await screen.findByRole("button", { name: /Open Process/i }));
    await screen.findByRole("heading", { name: /Select Process/i });
    const processRows = await screen.findAllByRole("button", { name: /PID/i });
    await user.click(processRows[0]);
    await user.click(screen.getByRole("button", { name: /^Attach$/i }));

    await waitFor(() => {
      expect(screen.getByText(/Process attached/i)).toBeInTheDocument();
    });

    await user.click(screen.getByRole("button", { name: /Save Table/i }));
    await waitFor(() => {
      expect(screen.getByText(/Table saved:/i)).toBeInTheDocument();
    });
    expect(screen.getByTitle("mock://watch-table/default.memtable.json")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Detach/i }));
    await waitFor(() => {
      expect(screen.getByText(/No process/i)).toBeInTheDocument();
    });
    expect(screen.queryByTitle("mock://watch-table/default.memtable.json")).not.toBeInTheDocument();
  });
});
