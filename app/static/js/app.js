const filter = document.getElementById("filter");
if (filter) {
  filter.addEventListener("input", () => {
    const needle = filter.value.toLowerCase();
    document.querySelectorAll("[data-row]").forEach((row) => {
      row.hidden = !row.textContent.toLowerCase().includes(needle);
    });
  });
}
