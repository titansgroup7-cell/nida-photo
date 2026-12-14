/**
 * A FIFO concurrency limiter with abort-while-waiting and execution timeout protection.
 *
 * Playwright/Chromium work (opening a browser context, navigating, logging in)
 * is heavy on RAM and CPU. This queue ensures only `limit` jobs run at once,
 * drops abandoned queued requests if their caller disconnects before starting,
 * and guarantees every acquired slot is released even if a job stalls.
 */

export interface QueueRunOptions {
  signal?: AbortSignal;
  timeoutMs?: number;
}

interface QueueWaiter {
  resolve: () => void;
  reject: (err: Error) => void;
  cleanup: () => void;
}

export class RequestQueue {
  private readonly limit: number;
  private active = 0;
  private readonly waiting: QueueWaiter[] = [];

  constructor(limit: number) {
    this.limit = Math.max(1, limit);
  }

  /** Current number of jobs actually running right now. */
  get activeCount(): number {
    return this.active;
  }

  /** Number of jobs waiting in line for a free slot. */
  get queuedCount(): number {
    return this.waiting.length;
  }

  private async acquire(signal?: AbortSignal): Promise<void> {
    if (signal?.aborted) {
      throw new Error('Request cancelled before starting.');
    }

    if (this.active < this.limit) {
      this.active += 1;
      return;
    }

    await new Promise<void>((resolve, reject) => {
      const waiter: QueueWaiter = {
        resolve: () => {
          waiter.cleanup();
          resolve();
        },
        reject: (err: Error) => {
          waiter.cleanup();
          reject(err);
        },
        cleanup: () => {
          if (signal) {
            signal.removeEventListener('abort', onAbort);
          }
        },
      };

      const onAbort = () => {
        const idx = this.waiting.indexOf(waiter);
        if (idx !== -1) {
          this.waiting.splice(idx, 1);
        }
        waiter.reject(new Error('Request cancelled while waiting in queue.'));
      };

      if (signal) {
        signal.addEventListener('abort', onAbort, { once: true });
      }

      this.waiting.push(waiter);
    });

    this.active += 1;
  }

  private release(): void {
    this.active = Math.max(0, this.active - 1);
    while (this.waiting.length > 0 && this.active < this.limit) {
      const next = this.waiting.shift();
      if (next) {
        next.resolve();
        return;
      }
    }
  }

  /**
   * Runs fn() once a slot is free, releasing the slot when it settles
   * or when `timeoutMs` elapses (preventing permanent slot leaks).
   */
  async run<T>(fn: () => Promise<T>, options: QueueRunOptions = {}): Promise<T> {
    const { signal, timeoutMs = 115_000 } = options;
    await this.acquire(signal);

    let released = false;
    const releaseOnce = () => {
      if (!released) {
        released = true;
        this.release();
      }
    };

    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      if (timeoutMs > 0) {
        return await Promise.race([
          fn(),
          new Promise<never>((_resolve, reject) => {
            timer = setTimeout(() => {
              releaseOnce();
              reject(new Error('Muda wa kuchakata ombi umeisha. Tafadhali jaribu tena.'));
            }, timeoutMs);
          }),
        ]);
      }
      return await fn();
    } finally {
      if (timer) clearTimeout(timer);
      releaseOnce();
    }
  }
}
