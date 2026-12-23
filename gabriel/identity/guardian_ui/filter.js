(() => {
  const queue = document.getElementById('case-queue');
  const controls = queue.querySelector('.queue-controls');
  const query = controls.querySelector('input');
  const state = controls.querySelector('select');
  const rows = [...queue.querySelectorAll('tr')].filter(row => row.querySelector('td'));
  function filter() {
    const term = query.value.trim().toLowerCase();
    let count = 0;
    for (const row of rows) {
      row.hidden = (state.value && row.cells[1].textContent !== state.value) ||
        ![...row.cells].some(cell => cell.textContent.toLowerCase().includes(term));
      if (!row.hidden) count++;
    }
    controls.querySelector('output').textContent = count ? count + ' of ' + rows.length + ' cases' : 'No matching cases';
  }
  controls.hidden = false;
  controls.addEventListener('input', filter);
  filter();
})();
