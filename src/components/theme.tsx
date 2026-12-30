"use client";
import { useEffect, useRef } from "react";
import { SunMoon, ChevronDown } from "lucide-react";
export const themeKey = "netscope-theme";
const themeChange = "netscope-theme-change";

export function resetThemePreference() {
  try {
    localStorage.removeItem(themeKey);
    window.dispatchEvent(new Event(themeChange));
    return true;
  } catch {
    return false;
  }
}

export function ThemeControl() {
  const select = useRef<HTMLSelectElement>(null);
  useEffect(() => {
    function sync() {
      let theme = "system";
      try {
        theme = localStorage.getItem(themeKey) ?? "system";
      } catch {}
      if (theme !== "light" && theme !== "dark") theme = "system";
      document.documentElement.dataset.theme = theme;
      if (select.current) select.current.value = theme;
    }
    sync();
    window.addEventListener("storage", sync);
    window.addEventListener(themeChange, sync);
    return () => {
      window.removeEventListener("storage", sync);
      window.removeEventListener(themeChange, sync);
    };
  }, []);
  return (
    <label className="theme">
      <SunMoon size={16} />
      <select
        aria-label="Theme"
        ref={select}
        defaultValue="system"
        onChange={(e) => {
          const theme = e.target.value;
          document.documentElement.dataset.theme = theme;
          try {
            localStorage.setItem(themeKey, theme);
          } catch {
            /* The current tab can still apply the preference. */
          }
        }}
      >
        <option value="system">System</option>
        <option value="light">Light</option>
        <option value="dark">Dark</option>
      </select>
      <ChevronDown size={12} />
    </label>
  );
}
