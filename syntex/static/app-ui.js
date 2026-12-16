"use strict";

const busyForms = Array.from(document.querySelectorAll("form[data-busy]"));

for (const form of busyForms) {
    form.addEventListener("submit", (event) => {
        if (form.dataset.running === "true") {
            event.preventDefault();
            return;
        }

        form.dataset.running = "true";
        form.querySelector(".form-status").textContent = form.dataset.busy;
        if (event.submitter) {
            event.submitter.setAttribute("aria-disabled", "true");
        }
    });
}

function openFindingFromFragment() {
    if (!/^#finding-\d+$/.test(window.location.hash)) {
        return null;
    }
    const finding = document.getElementById(window.location.hash.slice(1));
    if (finding instanceof HTMLDetailsElement) {
        finding.open = true;
        return finding;
    }
    return null;
}

window.addEventListener("hashchange", openFindingFromFragment);
window.addEventListener("pageshow", () => {
    for (const form of busyForms) {
        delete form.dataset.running;
        form.querySelector(".form-status").textContent = "";
        for (const button of form.querySelectorAll("[aria-disabled]")) {
            button.removeAttribute("aria-disabled");
        }
    }
    const finding = openFindingFromFragment();
    const feedback = document.querySelector("[data-focus]");
    if (finding && feedback?.classList.contains("notice-success")) {
        finding.querySelector(".disclosure-body").prepend(feedback);
    }
    if (feedback) {
        requestAnimationFrame(() => feedback.focus());
    }
});
