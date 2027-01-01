(function () {
  const element = document.getElementById("sensor-history-data");
  if (!element) return;
  const data = JSON.parse(element.textContent);
  const width = 900;
  const height = 280;
  const padding = { top: 20, right: 20, bottom: 35, left: 55 };
  const plotWidth = width - padding.left - padding.right;
  const plotHeight = height - padding.top - padding.bottom;
  const values = data.map((row) => row.value).filter((value) => value !== null);
  const min = values.length ? Math.min(...values) : 0;
  const max = values.length ? Math.max(...values) : 1;
  const range = max - min || 1;
  const statusColors = { up: "#6ee7b7", warning: "#f7c66a", down: "#ff91a2", paused: "#70a5ff", unknown: "#98a9bf" };

  function svgElement(name, attributes) {
    const node = document.createElementNS("http://www.w3.org/2000/svg", name);
    Object.entries(attributes).forEach(([key, value]) => node.setAttribute(key, value));
    return node;
  }

  function drawValue() {
    const svg = document.getElementById("sensor-value-chart");
    svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
    const points = data.filter((row) => row.value !== null);
    const line = points.map((row, index) => {
      const x = padding.left + (index / Math.max(1, points.length - 1)) * plotWidth;
      const y = padding.top + (1 - (row.value - min) / range) * plotHeight;
      return `${x},${y}`;
    }).join(" ");
    svg.append(svgElement("polyline", { points: line, fill: "none", stroke: "#70a5ff", "stroke-width": "2" }));
    points.forEach((row, index) => {
      const x = padding.left + (index / Math.max(1, points.length - 1)) * plotWidth;
      const y = padding.top + (1 - (row.value - min) / range) * plotHeight;
      svg.append(svgElement("circle", { cx: x, cy: y, r: "3", fill: statusColors[row.status] || "#98a9bf" }));
    });
  }

  function drawStatus() {
    const svg = document.getElementById("sensor-status-chart");
    svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
    const step = plotWidth / Math.max(1, data.length);
    data.forEach((row, index) => {
      const x = padding.left + index * step;
      svg.append(svgElement("rect", {
        x, y: padding.top, width: Math.max(1, step - 1), height: plotHeight,
        fill: statusColors[row.status] || "#98a9bf",
      }));
    });
  }

  drawValue();
  drawStatus();
}());
