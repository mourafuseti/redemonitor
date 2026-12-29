(function () {
  const dataElement = document.getElementById("history-data");
  if (!dataElement) return;

  const data = JSON.parse(dataElement.textContent);
  const parseDate = (value) => new Date(value.replace(" ", "T") + "Z");
  const width = 900;
  const height = 280;
  const padding = { left: 55, right: 20, top: 20, bottom: 40 };

  function svgNode(name, attributes) {
    const node = document.createElementNS("http://www.w3.org/2000/svg", name);
    Object.entries(attributes).forEach(([key, value]) => node.setAttribute(key, value));
    return node;
  }

  function text(svg, x, y, value, anchor) {
    const node = svgNode("text", {
      x, y, fill: "#91a0b8", "font-size": "12", "text-anchor": anchor || "start"
    });
    node.textContent = value;
    svg.appendChild(node);
  }

  function axis(svg, maxValue) {
    const plotWidth = width - padding.left - padding.right;
    const plotHeight = height - padding.top - padding.bottom;
    for (let i = 0; i <= 4; i += 1) {
      const y = padding.top + plotHeight * i / 4;
      svg.appendChild(svgNode("line", {
        x1: padding.left, x2: width - padding.right, y1: y, y2: y,
        stroke: "#ffffff15", "stroke-width": "1"
      }));
      text(svg, padding.left - 8, y + 4, Math.round(maxValue * (4 - i) / 4) + " ms", "end");
    }
    text(svg, padding.left, height - 10, parseDate(data[0].checked_at).toLocaleString(), "start");
    text(svg, width - padding.right, height - 10, parseDate(data[data.length - 1].checked_at).toLocaleString(), "end");
  }

  function drawLatency() {
    const svg = document.getElementById("latency-chart");
    svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
    const points = data.filter((item) => item.ping_ms !== null);
    if (!points.length) {
      text(svg, width / 2, height / 2, "Nenhuma latência registrada", "middle");
      return;
    }
    const maxValue = Math.max(1, ...points.map((item) => item.ping_ms));
    axis(svg, maxValue);
    const plotWidth = width - padding.left - padding.right;
    const plotHeight = height - padding.top - padding.bottom;
    const coordinates = points.map((item, index) => {
      const x = padding.left + (points.length === 1 ? plotWidth / 2 : plotWidth * index / (points.length - 1));
      const y = padding.top + plotHeight - (item.ping_ms / maxValue) * plotHeight;
      return `${x},${y}`;
    });
    svg.appendChild(svgNode("polyline", {
      points: coordinates.join(" "), fill: "none", stroke: "#6ee7b7", "stroke-width": "3",
      "stroke-linejoin": "round", "stroke-linecap": "round"
    }));
    coordinates.forEach((point) => {
      const [x, y] = point.split(",");
      svg.appendChild(svgNode("circle", { cx: x, cy: y, r: "3", fill: "#6ee7b7" }));
    });
  }

  function drawStatus() {
    const svg = document.getElementById("status-chart");
    svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
    const plotWidth = width - padding.left - padding.right;
    const plotHeight = height - padding.top - padding.bottom;
    const barWidth = Math.max(2, plotWidth / data.length - 2);
    data.forEach((item, index) => {
      const x = padding.left + plotWidth * index / data.length;
      const y = item.online ? padding.top + plotHeight * 0.2 : padding.top + plotHeight * 0.65;
      const barHeight = item.online ? plotHeight * 0.45 : plotHeight * 0.25;
      svg.appendChild(svgNode("rect", {
        x, y, width: barWidth, height: barHeight,
        fill: item.online ? "#2ecc71" : "#ef5261", rx: "2"
      }));
    });
    text(svg, padding.left, padding.top + 10, "ONLINE", "start");
    text(svg, padding.left, padding.top + plotHeight * 0.65 + 12, "OFFLINE", "start");
    text(svg, padding.left, height - 10, parseDate(data[0].checked_at).toLocaleString(), "start");
    text(svg, width - padding.right, height - 10, parseDate(data[data.length - 1].checked_at).toLocaleString(), "end");
  }

  drawLatency();
  drawStatus();
}());
