import { useEffect, useState } from 'react';

export function useTheme() {
  const [dark, setDark] = useState(() => {
    return localStorage.getItem('dg_theme') === 'dark';
  });

  useEffect(() => {
    const root = document.documentElement;
    if (dark) {
      root.classList.add('dark');
      localStorage.setItem('dg_theme', 'dark');
    } else {
      root.classList.remove('dark');
      localStorage.setItem('dg_theme', 'light');
    }
  }, [dark]);

  return { dark, toggleTheme: () => setDark((prev) => !prev) };
}
