"""Gráficas de barras SVG para los reportes locales."""

from html import escape


def bar_chart(title: str, labels: list[str], series: list[tuple[str, str, list[int]]],
              y: int) -> tuple[list[str], int]:
    totals = [sum(values[index] for _, _, values in series) for index in range(len(labels))]
    scale = 490 / max(1, *totals)
    markup = [f'<text x="26" y="{y}" class="heading">{escape(title)}</text>']
    legend_x = 26
    for label, color, _ in series:
        markup.extend([
            f'<rect x="{legend_x}" y="{y + 15}" width="14" height="14" rx="3" fill="{color}"/>',
            f'<text x="{legend_x + 21}" y="{y + 27}">{escape(label)}</text>',
        ])
        legend_x += 225
    for index, (label, total) in enumerate(zip(labels, totals)):
        row = y + 53 + index * 31
        markup.extend([
            f'<text x="26" y="{row + 5}">{escape(label)}</text>',
            f'<rect x="222" y="{row - 9}" width="490" height="18" rx="4" fill="#eef2f7"/>',
        ])
        start = 222.0
        for _, color, values in series:
            width = scale * values[index]
            if width:
                markup.append(
                    f'<rect x="{start:.2f}" y="{row - 9}" width="{width:.2f}" '
                    f'height="18" fill="{color}"/>'
                )
                start += width
        markup.append(f'<text x="728" y="{row + 5}" class="number">{total}</text>')
    return markup, y + 53 + len(labels) * 31


def format_charts(rows: list[tuple[str, int, int, int]]) -> str:
    labels = [label for label, *_ in rows]
    coverage, after_coverage = bar_chart(
        "Archivos analizados por contexto", labels,
        [("Analizados", "#175a8c", [scanned for _, scanned, _, _ in rows])], 40,
    )
    findings, height = bar_chart(
        "Operaciones señaladas por contexto", labels,
        [
            ("Hallazgos potenciales", "#9a3412", [potential for _, _, potential, _ in rows]),
            ("Requieren revisión", "#6046a4", [review for _, _, _, review in rows]),
        ],
        after_coverage + 30,
    )
    return "\n".join([
        f'<svg xmlns="http://www.w3.org/2000/svg" width="790" height="{height + 10}" '
        f'viewBox="0 0 790 {height + 10}" role="img" aria-labelledby="title desc">',
        '<title id="title">Estadísticas del análisis</title>',
        '<desc id="desc">Conteo de archivos analizados y operaciones señaladas por contexto. '
        'Los valores también están en la tabla del informe.</desc>',
        '<style>text{font:15px system-ui,sans-serif;fill:#17283c}'
        '.heading{font-size:20px;font-weight:700}.number{font-weight:700}</style>',
        '<rect width="100%" height="100%" rx="14" fill="#fff"/>',
        *coverage, *findings, "</svg>", "",
    ])
