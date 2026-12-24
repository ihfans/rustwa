import { useEffect, useRef, useState } from "react";

const DELAY_MS = 300;

/**
 * Text input whose value is kept elsewhere (the URL) and written there once
 * typing pauses. `normalize` maps what is typed to what is stored.
 */
export function useDebouncedText(
  stored: string,
  store: (value: string) => void,
  normalize: (text: string) => string = (text) => text.trim(),
): [text: string, setText: (text: string) => void] {
  const [text, setText] = useState(stored);
  const lastStored = useRef(stored);
  const latest = useRef({ store, normalize });
  latest.current = { store, normalize };

  // Changed from outside, for example with the back button. Our own writes are
  // skipped, or they would undo what was typed in the meantime.
  useEffect(() => {
    if (stored === lastStored.current) return;
    lastStored.current = stored;
    setText(stored);
  }, [stored]);

  useEffect(() => {
    const timer = setTimeout(() => {
      const value = latest.current.normalize(text);
      if (value === lastStored.current) return;
      lastStored.current = value;
      latest.current.store(value);
    }, DELAY_MS);
    return () => clearTimeout(timer);
  }, [text]);

  return [text, setText];
}
