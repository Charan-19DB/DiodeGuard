import { useEffect, useState } from 'react';
import { Cpu, ShieldCheck } from 'lucide-react';
import { api } from '../api/client';
import { CardSkeleton } from '../components/Skeleton';

export default function ModelsPage() {
  const [models, setModels] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    api
      .getModels()
      .then((res) => setModels(res))
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false));
  }, []);

  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-white">
          AI Detection Models
        </h2>
        <p className="text-sm text-slate-500 dark:text-slate-400">
          Six specialized passive inference engines with cryptographic integrity verification
        </p>
      </div>

      {error && (
        <div className="p-4 rounded-2xl bg-rose-50 dark:bg-rose-950/50 border border-rose-200 dark:border-rose-800 text-sm text-rose-700 dark:text-rose-300">
          {error}
        </div>
      )}

      {loading ? (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-5">
          {Array.from({ length: 6 }).map((_, i) => (
            <CardSkeleton key={i} />
          ))}
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-5">
          {models.map((m) => (
            <div
              key={m.id}
              className="bg-white dark:bg-navy-800 border border-slate-200/80 dark:border-navy-700 rounded-2xl p-5 shadow-sm flex flex-col justify-between"
            >
              <div>
                <div className="flex items-start justify-between gap-3">
                  <div className="p-2.5 rounded-xl bg-indigo-50 dark:bg-indigo-950/60 text-indigo-600 dark:text-indigo-400">
                    <Cpu className="w-5 h-5" />
                  </div>
                  <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-xs font-medium bg-emerald-50 text-emerald-700 border border-emerald-200 dark:bg-emerald-950/50 dark:text-emerald-300 dark:border-emerald-800/60">
                    <ShieldCheck className="w-3.5 h-3.5" />
                    integrity: {m.integrity}
                  </span>
                </div>

                <h3 className="mt-4 text-base font-semibold text-slate-900 dark:text-white">
                  {m.name}
                </h3>
                <p className="mt-0.5 text-xs font-medium text-indigo-600 dark:text-indigo-400">
                  {m.threat_type} · {m.algorithm}
                </p>
                <p className="mt-2.5 text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                  {m.description}
                </p>
              </div>

              <div className="mt-5 pt-4 border-t border-slate-200/70 dark:border-navy-700 grid grid-cols-3 gap-2 text-center">
                <Metric label="Precision" value={`${(m.precision * 100).toFixed(1)}%`} />
                <Metric label="Recall" value={`${(m.recall * 100).toFixed(1)}%`} />
                <Metric label="F1-Score" value={`${(m.f1_score * 100).toFixed(1)}%`} />
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function Metric({ label, value }) {
  return (
    <div className="p-2 rounded-xl bg-slate-50 dark:bg-navy-900/70">
      <p className="text-[11px] text-slate-500 dark:text-slate-400">{label}</p>
      <p className="mt-0.5 text-sm font-semibold text-slate-900 dark:text-white">{value}</p>
    </div>
  );
}
