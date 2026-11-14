"use strict";

// Password visibility toggle
const revealButton = document.getElementById("reveal-password");
if (revealButton) {
  revealButton.addEventListener("click", () => {
    const passwordInput = document.getElementById("password");
    if (!passwordInput) return;
    const showing = passwordInput.type === "text";
    passwordInput.type = showing ? "password" : "text";
    revealButton.textContent = showing ? "Show" : "Hide";
    revealButton.setAttribute(
      "aria-label",
      showing ? "Show password" : "Hide password",
    );
  });
}

// Smooth simulation form submission
document.querySelectorAll(".sim-form").forEach((form) => {
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const submitBtn = form.querySelector("button");
    if (submitBtn) {
      submitBtn.style.opacity = "0.6";
      submitBtn.style.pointerEvents = "none";
    }
    try {
      const formData = new FormData(form);
      const resp = await fetch(form.action, {
        method: "POST",
        body: formData,
        headers: {
          "Accept": "application/json",
        },
      });
      if (resp.ok) {
        window.location.reload();
      } else {
        form.submit();
      }
    } catch {
      form.submit();
    }
  });
});
