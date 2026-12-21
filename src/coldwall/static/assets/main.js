const transcript = [
  ["sys", "$ coldwall demo --audit replay.jsonl"],
  ["sys", "COLDWALL   Testnet snapshot · disposable Ed25519 hotkey · no broadcast"],
  ["deny", "BLOCK    Synthetic wallet update: CW-2026-03, IOC, NO_PROOF"],
  ["deny", "BLOCK    Lookalike pin: CW-2025-02"],
  ["allow", "VERIFIED SDK attestation: RaoFoundation/subtensor release-train"],
  ["deny", "DENIED   set_weights: UID 7 would receive 100.00% of this vote."],
  ["deny", "DENIED   set_weights: Subnet 18 is outside the policy for subnet 17."],
  ["deny", "DENIED   export: The signer exposes no such operation."],
  ["deny", "DENIED   transfer / unstake / swap_coldkey: no such operation."],
  ["allow", "SIGNED   set_weights: 40/35/25 split verified."],
  ["deny", "DENIED   set_weights: Weight nonce already used or stale."],
  ["deny", "DENIED   btauth/1: Sender, receiver or HTTP route is outside policy."],
  ["allow", "SIGNED   btauth/1: POST /score for the pinned receiver."],
  ["sys", "VERIFIED Audit chain · entries linked and seals validated"],
];

const term = document.querySelector("[data-terminal]");
if (term) {
  const body = term.querySelector(".term-body");
  body.replaceChildren(
    ...transcript.map(([cls, text]) => {
      const line = document.createElement("div");
      line.className = `line blur ${cls}`;
      line.textContent = text;
      return line;
    }),
  );
  const reveal = () => {
    term.classList.add("reveal");
    term.querySelectorAll(".line").forEach((line, index) => {
      line.style.transitionDelay = `${Math.min(index * 70, 1200)}ms`;
    });
  };
  new IntersectionObserver((entries, observer) => {
    if (entries[0].isIntersecting) {
      reveal();
      observer.disconnect();
    }
  }, { threshold: 0.22 }).observe(term);
}

for (const service of document.querySelectorAll(".service")) {
  service.addEventListener("pointermove", (event) => {
    const rect = service.getBoundingClientRect();
    service.style.setProperty("--mx", `${((event.clientX - rect.left) / rect.width) * 100}%`);
    service.style.setProperty("--my", `${((event.clientY - rect.top) / rect.height) * 100}%`);
  });
}

for (const button of document.querySelectorAll("[data-copy]")) {
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(button.dataset.copy);
      button.classList.add("copied");
      setTimeout(() => button.classList.remove("copied"), 1100);
    } catch {
      const range = document.createRange();
      range.selectNodeContents(button.parentElement.querySelector("span"));
      const selection = getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
    }
  });
}
