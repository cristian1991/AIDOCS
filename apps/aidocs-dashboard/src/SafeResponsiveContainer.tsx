/**
 * SafeResponsiveContainer — LIVE-NUMBERS (2026-11-15).
 *
 * Recharts' ResponsiveContainer warns "width(-1) and height(-1) of chart should
 * be greater than 0" whenever it renders inside a box with no size yet — a tab
 * that is mounted but hidden (Usage), or the first paint before layout. This
 * wrapper measures its own box and mounts the chart only once that box has a
 * real width AND height, seeding the chart with the measured size.
 */
import { useLayoutEffect, useRef, useState, type ReactElement } from "react";
import { ResponsiveContainer } from "recharts";

export function SafeResponsiveContainer({ children }: { children: ReactElement }) {
  const ref = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState({ width: 0, height: 0 });

  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const measure = () => {
      const width = el.clientWidth;
      const height = el.clientHeight;
      setSize((prev) => (prev.width === width && prev.height === height ? prev : { width, height }));
    };
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(measure);
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  const ready = size.width > 0 && size.height > 0;
  return (
    <div ref={ref} data-testid="safe-chart-box" style={{ width: "100%", height: "100%", minWidth: 0, minHeight: 0 }}>
      {ready ? (
        <ResponsiveContainer width="100%" height="100%" initialDimension={size}>
          {children}
        </ResponsiveContainer>
      ) : null}
    </div>
  );
}
