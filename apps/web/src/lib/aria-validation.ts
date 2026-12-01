/**
 * Accessible form validation sync matching modern-web-guidance `validate-input-after-interaction`:
 * - Keeps aria-invalid="false" until :user-invalid matches
 * - Lists data-error ID in aria-describedby only while invalid
 * - Announces newly surfaced errors via a single polite live region
 */
export function attachAccessibleFormValidation(root: HTMLElement): () => void {
  const announcer = document.createElement("div");
  announcer.setAttribute("aria-live", "polite");
  announcer.classList.add("visually-hidden");
  document.body.append(announcer);

  let announceTimer: ReturnType<typeof setTimeout> | undefined;
  let announcedField: Element | undefined;
  const flagged = new WeakSet<Element>();
  const announced = new WeakSet<Element>();

  const linkError = (el: HTMLElement, shown: boolean) => {
    const errorId = el.dataset.error;
    if (!errorId) return;
    const ids = (el.getAttribute("aria-describedby") || "")
      .split(/\s+/)
      .filter((id) => id && id !== errorId);
    if (shown) ids.push(errorId);
    if (ids.length) el.setAttribute("aria-describedby", ids.join(" "));
    else el.removeAttribute("aria-describedby");
  };

  const spokenText = (node: HTMLElement): string => {
    const copy = node.cloneNode(true) as HTMLElement;
    copy.querySelectorAll('[aria-hidden="true"]').forEach((n) => n.remove());
    copy.querySelectorAll('[role="img"][aria-label]').forEach((n) => {
      n.replaceWith(`${n.getAttribute("aria-label")}: `);
    });
    return (copy.textContent || "").replace(/\s+/g, " ").trim();
  };

  const announceError = (el: HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement) => {
    const errorId = el.dataset.error;
    if (!errorId) return;
    const errorEl = document.getElementById(errorId);
    if (!errorEl) return;
    const labelText = el.labels?.[0] ? `${spokenText(el.labels[0])}: ` : "";
    if (announceTimer) clearTimeout(announceTimer);
    announcer.textContent = "";
    announcedField = el;
    announceTimer = setTimeout(() => {
      announcer.textContent = labelText + spokenText(errorEl);
    }, 450);
  };

  const syncAria = (target: EventTarget | null, shouldAnnounce = false) => {
    if (!(target instanceof HTMLElement)) return;
    if (!target.matches("input, select, textarea")) return;
    const el = target as HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement;

    let isInvalid = false;
    try {
      isInvalid = el.matches(":user-invalid");
    } catch {
      isInvalid = el.classList.contains("user-invalid-fallback");
    }

    if (isInvalid) {
      if (shouldAnnounce && !announced.has(el)) {
        announceError(el);
        announced.add(el);
      }
      el.setAttribute("aria-invalid", "true");
      linkError(el, true);
      flagged.add(el);
    } else if (flagged.has(el) || el.getAttribute("aria-invalid") !== "true") {
      el.setAttribute("aria-invalid", "false");
      linkError(el, false);
      flagged.delete(el);
      announced.delete(el);
      if (announcedField === el) {
        if (announceTimer) clearTimeout(announceTimer);
        announcer.textContent = "";
      }
    }
  };

  root.querySelectorAll("input, select, textarea").forEach((el) => syncAria(el));

  const onBlur = (e: Event) => syncAria(e.target, true);
  const onInput = (e: Event) => {
    if (e.target instanceof HTMLElement && e.target.hasAttribute("aria-invalid")) {
      syncAria(e.target);
    }
  };
  const onChange = (e: Event) => syncAria(e.target, true);
  const onInvalid = (e: Event) => {
    if (e.target instanceof Element) {
      announced.add(e.target);
      syncAria(e.target);
    }
  };
  const onReset = (e: Event) => {
    const form = e.target as HTMLFormElement;
    setTimeout(() => {
      Array.from(form.elements).forEach((el) => syncAria(el));
    });
  };

  root.addEventListener("blur", onBlur, true);
  root.addEventListener("input", onInput);
  root.addEventListener("change", onChange, true);
  root.addEventListener("invalid", onInvalid, true);
  root.addEventListener("reset", onReset, true);

  return () => {
    if (announceTimer) clearTimeout(announceTimer);
    announcer.remove();
    root.removeEventListener("blur", onBlur, true);
    root.removeEventListener("input", onInput);
    root.removeEventListener("change", onChange, true);
    root.removeEventListener("invalid", onInvalid, true);
    root.removeEventListener("reset", onReset, true);
  };
}
