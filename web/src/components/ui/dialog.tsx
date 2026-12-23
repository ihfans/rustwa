import { type ReactNode, useEffect, useId, useLayoutEffect, useRef } from "react";
import { cn } from "@/lib/utils";

/**
 * Modal dialog on the native <dialog> element: the browser makes the rest of
 * the page inert and keeps focus inside. Render it only while open. Focus goes
 * to the `[data-autofocus]` element, and back to the trigger afterwards (or to
 * the main region when the trigger is gone, such as a deleted row).
 */
export function Dialog({
  title,
  description,
  onClose,
  dismissible = true,
  className,
  children,
}: {
  title: string;
  description?: ReactNode;
  onClose: () => void;
  /** When false, Escape does nothing and the content must offer a way out. */
  dismissible?: boolean;
  className?: string;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const id = useId();

  useLayoutEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    const trigger = document.activeElement;
    dialog.showModal();
    dialog.querySelector<HTMLElement>("[data-autofocus]")?.focus();
    return () => {
      dialog.close();
      if (trigger instanceof HTMLElement) trigger.focus();
      // The action may remove the trigger now or with the next data update.
      const page = dialog.ownerDocument;
      setTimeout(() => {
        if (page.activeElement === page.body) page.getElementById("main-content")?.focus();
      }, 50);
    };
  }, []);

  // Native listeners: `cancel` and `close` must be seen for this dialog only.
  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    const onCancel = (event: Event) => {
      if (event.target !== dialog) return;
      event.preventDefault();
      if (dismissible) onClose();
    };
    // Browsers may close on a repeated Escape without a cancellable event.
    const onNativeClose = (event: Event) => {
      if (event.target !== dialog || dialog.open || !dialog.isConnected) return;
      if (dismissible) onClose();
      else dialog.showModal();
    };
    dialog.addEventListener("cancel", onCancel);
    dialog.addEventListener("close", onNativeClose);
    return () => {
      dialog.removeEventListener("cancel", onCancel);
      dialog.removeEventListener("close", onNativeClose);
    };
  }, [dismissible, onClose]);

  return (
    <dialog
      ref={ref}
      aria-labelledby={`${id}-title`}
      aria-describedby={description ? `${id}-description` : undefined}
      className={cn(
        "m-auto max-h-[calc(100dvh-2rem)] w-[calc(100%-2rem)] max-w-md overflow-y-auto rounded-lg border bg-card p-5 text-start text-card-foreground shadow-lg backdrop:bg-black/50",
        className,
      )}
    >
      <h2 id={`${id}-title`} className="text-lg font-semibold">
        {title}
      </h2>
      {description ? (
        <div id={`${id}-description`} className="mt-1.5 text-sm text-muted-foreground">
          {description}
        </div>
      ) : null}
      <div className="mt-4">{children}</div>
    </dialog>
  );
}

export function DialogActions({ children }: { children: ReactNode }) {
  return <div className="mt-5 flex flex-wrap justify-end gap-2">{children}</div>;
}
