"use client";

import { useEffect } from "react";
import { motion, useMotionValue, useReducedMotion, useSpring, useTransform } from "framer-motion";

/* Hero graphic: a small physical stack of papers on the desk. The top page is a
   report set in real micro-typography; an ochre highlighter marks the cited
   sentence, and an index card with the answer and its citation is tucked
   against the stack. Leans a few degrees toward the pointer; the sheets fan a
   little on hover. Illustrative sample content, hidden from screen readers. */

const SHEET = "absolute inset-0 rounded-[6px] bg-sheet shadow-[var(--shadow-paper)] transition-transform duration-500 ease-[cubic-bezier(0.23,1,0.32,1)]";

export function DocPreviewCard({ className = "" }: { className?: string }) {
  const reduce = useReducedMotion();
  const px = useMotionValue(0);
  const py = useMotionValue(0);
  const sx = useSpring(px, { stiffness: 90, damping: 20, mass: 0.8 });
  const sy = useSpring(py, { stiffness: 90, damping: 20, mass: 0.8 });
  const rotateY = useTransform(sx, [-1, 1], [-7, 3]);
  const rotateX = useTransform(sy, [-1, 1], [5, -1]);

  useEffect(() => {
    if (reduce) return;
    const onMove = (e: PointerEvent) => {
      if (e.pointerType !== "mouse") return;
      px.set((e.clientX / window.innerWidth) * 2 - 1);
      py.set((e.clientY / window.innerHeight) * 2 - 1);
    };
    window.addEventListener("pointermove", onMove, { passive: true });
    return () => window.removeEventListener("pointermove", onMove);
  }, [reduce, px, py]);

  return (
    <figure className={`relative ${className}`} aria-hidden="true">
      {/* warm pool of light on the desk */}
      <div className="absolute -inset-x-28 -inset-y-20 -z-10 rounded-full bg-[radial-gradient(closest-side,rgb(47_107_255/0.6)_45%,rgb(100_145_255/0.42)_68%,rgb(170_190_255/0.14)_86%,transparent)] blur-3xl dark:bg-[radial-gradient(closest-side,rgb(91_140_255/0.22),transparent)]" />
      <div className="absolute -bottom-10 -left-10 -z-10 size-64 rounded-full bg-[radial-gradient(closest-side,rgb(150_140_255/0.38),transparent)] blur-2xl" />

      <div className="[perspective:1600px]">
        <motion.div
          style={reduce ? { rotateX: 2, rotateY: -3, transformStyle: "preserve-3d" } : { rotateX, rotateY, transformStyle: "preserve-3d" }}
          className="group relative mx-auto aspect-[0.77] w-[26rem] max-sm:[zoom:0.74]"
        >
          {/* back sheet: a ledger table, with a sage folder tab */}
          <div className={`${SHEET} -rotate-[9deg] translate-x-[-12%] translate-y-[4%] group-hover:-rotate-[11deg] group-hover:translate-x-[-15%]`}>
            <span className="absolute -top-5 left-8 h-6 w-20 rounded-t-md bg-[#d6e2ff] shadow-[0_-1px_0_rgb(255_255_255/0.6)_inset] dark:bg-[#3d4f86]" />
            <div className="p-8 pt-9">
              <div className="h-2 w-24 rounded-full bg-[#0b0d12]/70" />
              <div className="mt-5 space-y-[9px]">
                {Array.from({ length: 16 }).map((_, i) => (
                  <div key={i} className="flex gap-3">
                    <div className="h-[3px] w-1/3 rounded-full bg-[#0b0d12]/20" />
                    <div className="h-[3px] w-1/4 rounded-full bg-[#0b0d12]/15" />
                    <div className="ml-auto h-[3px] w-12 rounded-full bg-[#0b0d12]/25" />
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* middle sheet: an invoice with a paperclip and a stamp */}
          <div className={`${SHEET} rotate-[6deg] translate-x-[11%] translate-y-[-3%] group-hover:rotate-[8deg] group-hover:translate-x-[14%]`}>
            <svg viewBox="0 0 24 60" className="absolute -top-6 right-12 h-16 w-6 text-[#8b8a84]" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round">
              <path d="M7 14v30a5 5 0 0 0 10 0V10a3.5 3.5 0 0 0-7 0v32" />
            </svg>
            <div className="p-8 pt-9">
              <div className="flex justify-between">
                <div className="h-2 w-20 rounded-full bg-[#0b0d12]/60" />
                <div className="h-2 w-14 rounded-full bg-[#0b0d12]/30" />
              </div>
              <div className="mt-6 space-y-3">
                {Array.from({ length: 7 }).map((_, i) => (
                  <div key={i} className="flex justify-between border-b border-[#0b0d12]/8 pb-2">
                    <div className="h-[3px] rounded-full bg-[#0b0d12]/20" style={{ width: `${40 + ((i * 13) % 30)}%` }} />
                    <div className="h-[3px] w-10 rounded-full bg-[#0b0d12]/30" />
                  </div>
                ))}
              </div>
              <div className="absolute bottom-10 left-8 -rotate-12 rounded-md border-2 border-[#2f6bff]/45 px-3 py-1 text-[0.55rem] font-semibold tracking-[0.2em] text-[#2f6bff]/60">
                RECEIVED
              </div>
            </div>
          </div>

          {/* top sheet: the cited report, with a folded corner */}
          <div
            className={`${SHEET} -rotate-[1deg] [clip-path:polygon(0_0,100%_0,100%_calc(100%-34px),calc(100%-34px)_100%,0_100%)] group-hover:-translate-y-1`}
          >
            <div className="flex h-full flex-col px-8 pb-7 pt-8 text-[#0b0d12]">
              <div className="flex items-center justify-between text-[0.5rem] font-medium tracking-[0.18em] text-[#0b0d12]/50">
                <span>HARBOURLINE FREIGHT</span>
                <span>Q3 2026</span>
              </div>
              <p className="serif mt-4 text-[1.6rem] font-normal leading-[1.05] tracking-[-0.01em]">Quarterly operations report</p>
              <div className="mt-4 h-px bg-[#0b0d12]/12" />
              <p className="mt-3 text-[0.5rem] font-medium tracking-[0.18em] text-[#0b0d12]/50">SECTION 2 &nbsp; REVENUE</p>
              <div className="mt-2.5 space-y-2.5 text-[0.66rem] leading-[1.65] text-[#0b0d12]/80">
                <p>Shipments grew steadily as the new Pune hub came online in August, taking pressure off the Mumbai depot during the festive peak.</p>
                <p>
                  <span className="doc-cite">Net revenue for Q3 rose 18% to ₹42.6 crore, driven mainly by same-day delivery contracts.</span> Operating costs
                  rose more slowly, at 7%, as fuel prices held flat.
                </p>
                <p>On-time delivery improved to 96.4%. Two warehouse leases come up for renewal in January.</p>
              </div>
              <table className="mt-5 w-full text-[0.62rem] tabular-nums text-[#0b0d12]/80">
                <thead>
                  <tr className="border-b border-[#0b0d12]/20 text-left text-[0.5rem] tracking-[0.16em] text-[#0b0d12]/50">
                    <th className="pb-1.5 font-medium">METRIC</th>
                    <th className="pb-1.5 text-right font-medium">Q2</th>
                    <th className="pb-1.5 text-right font-medium">Q3</th>
                  </tr>
                </thead>
                <tbody>
                  {[
                    ["Net revenue (₹ cr)", "36.1", "42.6"],
                    ["Operating costs (₹ cr)", "27.4", "29.3"],
                    ["On-time delivery", "93.8%", "96.4%"],
                  ].map(([m, a, b]) => (
                    <tr key={m} className="border-b border-[#0b0d12]/8">
                      <td className="py-1.5">{m}</td>
                      <td className="py-1.5 text-right">{a}</td>
                      <td className="py-1.5 text-right font-medium text-[#0b0d12]">{b}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <p className="mt-auto text-[0.55rem] tracking-[0.18em] text-[#0b0d12]/45">PAGE 4</p>
            </div>
          </div>
          {/* the folded corner itself */}
          <div className="pointer-events-none absolute bottom-0 right-0 size-[34px] origin-bottom-right -rotate-[1deg]">
            <div className="size-full rounded-tl-[4px] bg-[linear-gradient(135deg,#f1f3f7_45%,#d8dde7_100%)] shadow-[-3px_-3px_6px_-2px_rgb(30_45_90/0.18)] [clip-path:polygon(0_0,100%_0,0_100%)]" />
          </div>

          {/* index card with the answer, tucked against the stack */}
          <div className="absolute -bottom-10 -left-6 w-[14.5rem] sm:-left-16" style={{ transform: "translateZ(50px)" }}>
            <div className="doc-pop rotate-[-3deg] rounded-[5px] bg-white px-4 pb-3.5 pt-3 shadow-[var(--shadow-paper)] ring-1 ring-[#0b0d12]/6">
              <p className="text-[0.55rem] font-medium tracking-[0.18em] text-[#0b0d12]/50">ANSWER</p>
              <p className="serif mt-1.5 text-[1.05rem] leading-snug text-[#0b0d12]">
                Net revenue rose 18% in Q3, to ₹42.6 crore.
                <sup className="ml-0.5 text-[0.62rem] font-semibold text-[#2f6bff]">1</sup>
              </p>
              <p className="mt-2.5 border-t border-dashed border-[#0b0d12]/20 pt-2 text-[0.62rem] text-[#0b0d12]/60">1 &nbsp;q3-operations-report.pdf, page 4</p>
            </div>
          </div>
        </motion.div>
      </div>

      <figcaption className="label mt-16 text-center sm:mt-14">Fig. 1 &nbsp; A cited sentence, marked on its page</figcaption>
    </figure>
  );
}
