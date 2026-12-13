"use client";

import { Languages } from "lucide-react";

import { Button } from "@/components/ui/button";
import { type Locale, LOCALES, locale, setLocale, t as tt } from "@/i18n";

// Cycles through the available UI locales (English ↔ Português Brasil),
// mirroring the theme switcher's one-click pattern. The choice persists
// in localStorage; English stays the default for new visitors.
export function LocaleSwitcher() {
  const cycle = () => {
    const idx = LOCALES.findIndex((l) => l.code === locale);
    const next = LOCALES[(idx + 1) % LOCALES.length].code as Locale;
    setLocale(next);
  };

  const current = LOCALES.find((l) => l.code === locale);
  return (
    <Button
      size="icon"
      onClick={cycle}
      aria-label={tt("Interface language: {current}. Click to switch", { current: current?.label ?? locale })}
      title={tt("Interface language")}
      className="gap-1 px-2"
    >
      <Languages className="size-4" />
      <span className="font-medium text-xs">{locale === "pt-BR" ? "PT" : "EN"}</span>
    </Button>
  );
}
