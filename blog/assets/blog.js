const dialog = document.getElementById("lightbox");
const dialogImg = document.getElementById("lightbox-img");
const dialogCaption = document.getElementById("lightbox-caption");
const dialogBody = dialog ? dialog.querySelector(".lightbox-body") : null;

for (const trigger of document.querySelectorAll(".chart-trigger")) {
  trigger.addEventListener("click", () => {
    const innerImg = trigger.querySelector("img");
    dialogImg.src = trigger.dataset.fullSrc || innerImg.src;
    dialogImg.alt = innerImg.alt;
    dialogCaption.textContent = trigger.dataset.caption || innerImg.alt;
    if (dialogBody) {
      dialogBody.classList.toggle("lightbox-body--dark", trigger.dataset.dark === "true");
    }
    dialog.showModal();
  });
}

if (dialog) {
  dialog.addEventListener("close", () => {
    dialogImg.removeAttribute("src");
    dialogImg.alt = "";
    if (dialogBody) {
      dialogBody.classList.remove("lightbox-body--dark");
    }
  });

  if (!("closedBy" in HTMLDialogElement.prototype)) {
    dialog.addEventListener("click", (event) => {
      if (event.target !== dialog) return;
      const rect = dialog.getBoundingClientRect();
      const isDialogContent =
        rect.top <= event.clientY &&
        event.clientY <= rect.top + rect.height &&
        rect.left <= event.clientX &&
        event.clientX <= rect.left + rect.width;
      if (isDialogContent) return;
      dialog.close();
    });
  }
}

/* Preserve active #section anchor when toggling EN <-> TR */
for (const langLink of document.querySelectorAll('.lang-switch a:not([aria-current="page"])')) {
  langLink.addEventListener("click", (event) => {
    if (!window.location.hash) return;
    event.preventDefault();
    window.location.href = langLink.href.split("#")[0] + window.location.hash;
  });
}

/* Reading progress bar */
const progressBar = document.querySelector(".read-progress");
if (progressBar) {
  let ticking = false;
  const updateProgress = () => {
    const doc = document.documentElement;
    const maxScroll = doc.scrollHeight - window.innerHeight;
    const ratio = maxScroll > 0 ? Math.min(1, Math.max(0, window.scrollY / maxScroll)) : 0;
    progressBar.style.setProperty("--progress", ratio.toFixed(4));
    ticking = false;
  };
  updateProgress();
  window.addEventListener(
    "scroll",
    () => {
      if (ticking) return;
      ticking = true;
      window.requestAnimationFrame(updateProgress);
    },
    { passive: true },
  );
  window.addEventListener("resize", updateProgress, { passive: true });
}

/* Light/Dark theme toggle */
const themeToggle = document.querySelector(".theme-toggle");
if (themeToggle) {
  const isTr = document.documentElement.lang.toLowerCase().startsWith("tr");
  const mediaQuery = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;

  const getActiveTheme = () => {
    const explicit = document.documentElement.dataset.theme;
    if (explicit === "light" || explicit === "dark") return explicit;
    return mediaQuery && mediaQuery.matches ? "dark" : "light";
  };

  const syncButton = () => {
    const current = getActiveTheme();
    const isDark = current === "dark";
    themeToggle.setAttribute("aria-pressed", String(isDark));
    if (isTr) {
      themeToggle.textContent = isDark ? "Açık" : "Koyu";
      themeToggle.setAttribute("aria-label", isDark ? "Açık temaya geç" : "Koyu temaya geç");
    } else {
      themeToggle.textContent = isDark ? "Light" : "Dark";
      themeToggle.setAttribute("aria-label", isDark ? "Switch to light theme" : "Switch to dark theme");
    }
  };

  syncButton();
  themeToggle.addEventListener("click", () => {
    const next = getActiveTheme() === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    try {
      window.localStorage.setItem("sid206-theme", next);
    } catch (_) {
      /* ignore storage restrictions */
    }
    syncButton();
  });

  if (mediaQuery && mediaQuery.addEventListener) {
    mediaQuery.addEventListener("change", () => {
      if (!document.documentElement.dataset.theme) {
        syncButton();
      }
    });
  }
}
