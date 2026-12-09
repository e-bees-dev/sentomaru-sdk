// Test support only (not shipped, not in package.json "files"): the smallest Observable with RxJS semantics for `from(promise)`, `pipe` and `switchMap`, so
// the Angular interceptor is tested against a lazy, subscribable stream WITHOUT installing rxjs (the package has no dependency; installing one needs
// an explicit approval). Lazy: nothing runs until subscribe. Errors reach `error`. Unsubscribe stops delivery. It is NOT RxJS: a run against real
// rxjs + @angular/common/http is still to be done (README, "Not done here").

export class Observable {
  constructor(subscribe) { this._subscribe = subscribe; }

  subscribe(observer = {}) {
    const sink = typeof observer === 'function' ? { next: observer } : observer;
    let closed = false;
    const safe = {
      next: value => { if (!closed) sink.next?.(value); },
      error: err => { if (!closed) { closed = true; sink.error?.(err); } },
      complete: () => { if (!closed) { closed = true; sink.complete?.(); } },
    };
    let teardown;
    try { teardown = this._subscribe(safe); } catch (err) { safe.error(err); }
    return { unsubscribe: () => { closed = true; if (typeof teardown === 'function') teardown(); else teardown?.unsubscribe?.(); }, get closed() { return closed; } };
  }

  pipe(...operators) { return operators.reduce((source, op) => op(source), this); }
}

export const of = (...values) => new Observable(o => { for (const v of values) o.next(v); o.complete(); });

export const from = promise => new Observable(o => {
  let live = true;
  Promise.resolve(promise).then(v => { if (live) { o.next(v); o.complete(); } }, e => { if (live) o.error(e); });
  return () => { live = false; };
});

export const switchMap = project => source => new Observable(o => {
  let inner = null, outerDone = false, innerDone = true;
  const outer = source.subscribe({
    next: value => {
      inner?.unsubscribe();
      innerDone = false;
      let projected;
      try { projected = project(value); } catch (e) { o.error(e); return; }
      inner = projected.subscribe({
        next: v => o.next(v),
        error: e => o.error(e),
        complete: () => { innerDone = true; if (outerDone) o.complete(); },
      });
    },
    error: e => o.error(e),
    complete: () => { outerDone = true; if (innerDone) o.complete(); },
  });
  return () => { outer.unsubscribe(); inner?.unsubscribe(); };
});

/** Collects a stream: resolves with the values on complete, rejects on error. */
export const collect = observable => new Promise((resolve, reject) => {
  const values = [];
  observable.subscribe({ next: v => values.push(v), error: reject, complete: () => resolve(values) });
});
