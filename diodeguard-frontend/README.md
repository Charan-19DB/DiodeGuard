# DiodeGuard — Frontend (SOC Dashboard)

React 18 + Vite + Tailwind CSS + Recharts dashboard for real-time unidirectional cyber threat monitoring.

## Features
- Light (`#F8FAFC`) & Deep-Navy Dark theme toggle
- Live WebSocket alert feed (`/ws/alerts`) & glowing AI status indicator
- Unidirectional Data Diode link topology bar
- Local-timezone formatting across all charts and tables
- Alerts triage drawer (`Acknowledge` / `Resolve`) + **Export CSV**
- Paginated Flows table & AI Models integrity/metrics cards

## Environment Variables (Vercel)
| Key | Value |
| :--- | :--- |
| `VITE_API_URL` | `https://diodeguard-fnih.onrender.com` |
| `VITE_WS_URL` | `wss://diodeguard-fnih.onrender.com/ws/alerts` |

## Local Development
```powershell
npm install
npm run dev
```
Open `http://localhost:5173`.
