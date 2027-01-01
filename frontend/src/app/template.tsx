"use client";

import { motion, useReducedMotion } from "framer-motion";

/* Page transition between Ask and Documents: the new page slides in from the
   side it sits on in the nav, and clears a soft blur. Skipped with reduced motion. */
export default function Template({ children }: { children: React.ReactNode }) {
  const reduce = useReducedMotion();
  if (reduce) return <>{children}</>;
  return (
    <motion.div
      className="flex flex-1 flex-col"
      initial={{ opacity: 0, x: 24, filter: "blur(6px)" }}
      // Clear the filter afterwards: a leftover filter would trap position:fixed children (the phone source sheet).
      animate={{ opacity: 1, x: 0, filter: "blur(0px)", transitionEnd: { filter: "none" } }}
      transition={{ duration: 0.55, ease: [0.16, 1, 0.3, 1] }}
    >
      {children}
    </motion.div>
  );
}
