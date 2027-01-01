(function () {
  const valid = /^#[0-9a-f]{6}$/i;
  document.querySelectorAll("[data-color-picker]").forEach((picker) => {
    const form = picker.form;
    const text = form?.querySelector("[data-color-text]");
    if (!form || !text) return;
    text.value = picker.value;
    picker.addEventListener("input", () => {
      text.value = picker.value;
    });
    text.addEventListener("input", () => {
      if (valid.test(text.value)) {
        picker.value = text.value.toLowerCase();
      }
    });
    form.addEventListener("submit", () => {
      if (valid.test(text.value)) {
        picker.value = text.value.toLowerCase();
      }
    });
  });
}());
