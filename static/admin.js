const form = document.getElementById("admin-login-form");
const errorMessage = document.getElementById("admin-login-error");
const submitButton = form.querySelector('button[type="submit"]');

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  errorMessage.hidden = true;
  submitButton.disabled = true;

  try {
    const response = await fetch("/api/admin/login", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": document.querySelector('meta[name="csrf-token"]').content,
      },
      body: JSON.stringify({
        username: document.getElementById("admin-username").value.trim(),
        password: document.getElementById("admin-password").value,
      }),
    });
    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.error || `Sign in failed (${response.status}).`);
    }
    window.location.replace("/");
  } catch (error) {
    errorMessage.textContent = error.message;
    errorMessage.hidden = false;
  } finally {
    submitButton.disabled = false;
  }
});
