export function CardSkeleton() {
  return (
    <div className="bg-white dark:bg-navy-800 border border-slate-200/80 dark:border-navy-700 rounded-2xl p-5 shadow-sm animate-pulse">
      <div className="h-3 w-24 bg-slate-200 dark:bg-navy-700 rounded" />
      <div className="mt-3 h-7 w-20 bg-slate-200 dark:bg-navy-700 rounded" />
      <div className="mt-2 h-2.5 w-32 bg-slate-100 dark:bg-navy-700/60 rounded" />
    </div>
  );
}

export function TableSkeleton({ rows = 6 }) {
  return (
    <div className="space-y-3 animate-pulse">
      {Array.from({ length: rows }).map((_, i) => (
        <div
          key={i}
          className="h-12 w-full bg-slate-100 dark:bg-navy-700/50 rounded-xl"
        />
      ))}
    </div>
  );
}
