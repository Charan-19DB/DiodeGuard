import { X, CheckCircle2, ShieldCheck, Activity } from 'lucide-react';
import SeverityBadge from './SeverityBadge';

export default function AlertDetailDrawer({ alert, onClose, onUpdateStatus, updating }) {
  if (!alert) return null;

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-slate-950/35 backdrop-blur-[1px]">
      <div className="w-full max-w-md bg-white dark:bg-navy-800 h-full shadow-2xl border-l border-slate-200 dark:border-navy-700 flex flex-col animate-slide-in">
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200 dark:border-navy-700">
          <div>
            <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Alert #{alert.id}
            </p>
            <h3 className="text-lg font-semibold text-slate-900 dark:text-white">
              {alert.threat_type}
            </h3>
          </div>
          <button
            onClick={onClose}
            className="p-2 rounded-xl text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-navy-700 transition"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-6 space-y-5 text-sm">
          <div className="flex items-center justify-between">
            <SeverityBadge severity={alert.severity} />
            <span className="text-xs px-2.5 py-1 rounded-full bg-slate-100 dark:bg-navy-700 text-slate-700 dark:text-slate-300 capitalize font-medium">
              Status: {alert.status}
            </span>
          </div>

          <div className="p-4 rounded-xl bg-slate-50 dark:bg-navy-900/80 border border-slate-200/80 dark:border-navy-700">
            <p className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-1">
              Detection Summary
            </p>
            <p className="text-slate-800 dark:text-slate-200 leading-relaxed">
              {alert.summary}
            </p>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <InfoBox label="Detection Model" value={alert.model_name} />
            <InfoBox label="Confidence" value={`${(alert.confidence * 100).toFixed(1)}%`} />
            <InfoBox label="Source IP" value={alert.source_ip} mono />
            <InfoBox label="Destination" value={`${alert.destination_ip}:${alert.destination_port}`} mono />
            <InfoBox label="Protocol" value={alert.protocol} />
            <InfoBox label="Flow ID" value={`#${alert.flow_id}`} mono />
          </div>

          <div className="p-4 rounded-xl border border-slate-200/80 dark:border-navy-700 space-y-2.5">
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
              <Activity className="w-4 h-4 text-indigo-500" />
              60s Sliding-Window Telemetry
            </div>
            <div className="flex justify-between">
              <span className="text-slate-500 dark:text-slate-400">Port Shannon Entropy (60s)</span>
              <span className="font-mono font-medium text-slate-900 dark:text-white">
                {Number(alert.port_entropy_60s).toFixed(4)}
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-500 dark:text-slate-400">Beaconing CV (σ / μ)</span>
              <span className="font-mono font-medium text-slate-900 dark:text-white">
                {Number(alert.beaconing_cv_60s).toFixed(4)}
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-500 dark:text-slate-400">Beaconing Flag (CV &lt; 0.05)</span>
              <span
                className={`font-medium ${
                  alert.beaconing_flagged
                    ? 'text-rose-600 dark:text-rose-400'
                    : 'text-slate-700 dark:text-slate-300'
                }`}
              >
                {alert.beaconing_flagged ? 'Flagged' : 'Normal'}
              </span>
            </div>
            {alert.flow && (
              <>
                <div className="flex justify-between">
                  <span className="text-slate-500 dark:text-slate-400">Packet Count / Avg Size</span>
                  <span className="font-mono text-slate-900 dark:text-white">
                    {alert.flow.packet_count} pkts / {alert.flow.avg_packet_size} B
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500 dark:text-slate-400">Flow Entropy</span>
                  <span className="font-mono text-slate-900 dark:text-white">
                    {Number(alert.flow.entropy).toFixed(3)}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500 dark:text-slate-400">JA3 Fingerprint</span>
                  <span className="font-mono text-xs text-slate-700 dark:text-slate-300 truncate max-w-[180px]">
                    {alert.flow.ja3_fingerprint}
                  </span>
                </div>
              </>
            )}
          </div>
        </div>

        <div className="p-5 border-t border-slate-200 dark:border-navy-700 flex items-center gap-3">
          {alert.status === 'open' && (
            <button
              disabled={updating}
              onClick={() => onUpdateStatus(alert.id, 'acknowledged')}
              className="flex-1 py-2.5 px-4 rounded-xl border border-slate-300 dark:border-navy-600 text-slate-700 dark:text-slate-200 font-medium hover:bg-slate-50 dark:hover:bg-navy-700 transition disabled:opacity-50"
            >
              Acknowledge
            </button>
          )}
          {alert.status !== 'resolved' && (
            <button
              disabled={updating}
              onClick={() => onUpdateStatus(alert.id, 'resolved')}
              className="flex-1 inline-flex items-center justify-center gap-2 py-2.5 px-4 rounded-xl bg-gradient-to-r from-indigo-500 to-sky-500 text-white font-medium shadow-sm hover:opacity-95 transition disabled:opacity-50"
            >
              <CheckCircle2 className="w-4 h-4" />
              Resolve Alert
            </button>
          )}
          {alert.status === 'resolved' && (
            <div className="w-full flex items-center justify-center gap-2 py-2 text-emerald-600 dark:text-emerald-400 font-medium">
              <ShieldCheck className="w-4 h-4" />
              Resolved {alert.acknowledged_by ? `by ${alert.acknowledged_by}` : ''}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function InfoBox({ label, value, mono = false }) {
  return (
    <div className="p-3 rounded-xl bg-slate-50 dark:bg-navy-900/70 border border-slate-200/70 dark:border-navy-700">
      <p className="text-[11px] font-medium text-slate-500 dark:text-slate-400">{label}</p>
      <p
        className={`mt-1 text-xs font-medium text-slate-900 dark:text-white truncate ${
          mono ? 'font-mono' : ''
        }`}
      >
        {value}
      </p>
    </div>
  );
}
