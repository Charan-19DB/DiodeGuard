import { useState } from 'react';
import { Zap, CheckCircle2, AlertCircle } from 'lucide-react';
import { api } from '../api/client';

const ATTACKS = [
  {
    type: 'DDoS',
    desc: 'High-rate volumetric SYN/UDP flood targeting internal web ingress.',
  },
  {
    type: 'Botnet C2',
    desc: 'Periodic 60s beaconing burst triggering CV < 0.05 regularity.',
  },
  {
    type: 'DGA',
    desc: 'High-entropy algorithmic DNS queries for covert C2 resolution.',
  },
  {
    type: 'Encrypted Malware',
    desc: 'TLS flow matching a known-malicious JA3 client fingerprint.',
  },
  {
    type: 'Reconnaissance',
    desc: 'Multi-port sweep raising 60s destination port Shannon entropy.',
  },
  {
    type: 'Data Exfiltration',
    desc: 'Large high-entropy outbound-staged transfer anomaly.',
  },
];

export default function SimulatorPage() {
  const [busyType, setBusyType] = useState('');
  const [feedback, setFeedback] = useState(null);

  const trigger = async (type) => {
    setBusyType(type);
    setFeedback(null);
    try {
      const res = await api.simulateAttack(type);
      setFeedback({
        ok: true,
        message: `Triggered ${res.flows_generated} simulated ${type} flow(s) and broadcast live alert(s) to the dashboard.`,
      });
    } catch (err) {
      setFeedback({ ok: false, message: err.message });
    } finally {
      setBusyType('');
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-white">
          Attack Simulator (Admin Demo Panel)
        </h2>
        <p className="text-sm text-slate-500 dark:text-slate-400">
          Inject controlled unidirectional threat bursts to demonstrate real-time AI detection
        </p>
      </div>

      {feedback && (
        <div
          className={`flex items-center gap-2.5 p-4 rounded-2xl border text-sm ${
            feedback.ok
              ? 'bg-emerald-50 dark:bg-emerald-950/50 border-emerald-200 dark:border-emerald-800 text-emerald-700 dark:text-emerald-300'
              : 'bg-rose-50 dark:bg-rose-950/50 border-rose-200 dark:border-rose-800 text-rose-700 dark:text-rose-300'
          }`}
        >
          {feedback.ok ? (
            <CheckCircle2 className="w-4 h-4 shrink-0" />
          ) : (
            <AlertCircle className="w-4 h-4 shrink-0" />
          )}
          <span>{feedback.message}</span>
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
        {ATTACKS.map((atk) => (
          <div
            key={atk.type}
            className="bg-white dark:bg-navy-800 border border-slate-200/80 dark:border-navy-700 rounded-2xl p-5 shadow-sm flex flex-col justify-between"
          >
            <div>
              <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                {atk.type}
              </h3>
              <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
                {atk.desc}
              </p>
            </div>
            <button
              disabled={busyType !== ''}
              onClick={() => trigger(atk.type)}
              className="mt-5 w-full inline-flex items-center justify-center gap-2 py-2.5 px-4 rounded-xl bg-gradient-to-r from-indigo-500 to-sky-500 text-white text-xs font-semibold shadow-sm hover:opacity-95 transition disabled:opacity-50"
            >
              <Zap className="w-4 h-4" />
              {busyType === atk.type ? 'Injecting Flow...' : `Trigger ${atk.type}`}
            </button>
          </div>
        ))}
      </div>
    </div>
  );
}
