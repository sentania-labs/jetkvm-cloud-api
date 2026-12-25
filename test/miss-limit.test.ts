import type { Response } from "express";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { missLimit } from "../src/miss-limit";

const response = () =>
  ({ set: vi.fn() }) as unknown as Response & { set: ReturnType<typeof vi.fn> };
const refused = expect.objectContaining({ status: 429, message: "Too many requests" });

describe("missLimit", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("allows max misses in any window, not in each of a row of windows", () => {
    const take = missLimit({ windowMs: 1000, max: 3, maxKeys: 10 });
    take("a", response());
    vi.advanceTimersByTime(900);
    take("a", response());
    take("a", response());

    // The first has ended, the other two count until a window after them
    vi.advanceTimersByTime(200);
    take("a", response());
    const res = response();
    expect(() => take("a", res)).toThrow(refused);
    expect(res.set).toHaveBeenCalledWith("Retry-After", "1");
    take("b", response());
  });

  it("counts what is running, and takes back what was no miss", () => {
    const take = missLimit({ windowMs: 1000, max: 2, maxKeys: 10 });
    const giveBack = take("a", response());
    take("a", response());
    expect(() => take("a", response())).toThrow(refused);

    giveBack();
    take("a", response());
    expect(() => take("a", response())).toThrow(refused);
  });

  it("refuses a new key when it is full, and forgets none that has a miss", () => {
    const take = missLimit({ windowMs: 5000, max: 1, maxKeys: 2 });
    take("a", response());
    take("b", response())();
    take("b", response());

    const res = response();
    expect(() => take("c", res)).toThrow(refused);
    expect(res.set).toHaveBeenCalledWith("Retry-After", "5");
    expect(() => take("a", response())).toThrow(refused);

    vi.advanceTimersByTime(5000);
    take("c", response());
  });
});
