"""Genera los cinco notebooks finales con sus salidas ejecutadas."""

from pathlib import Path

import nbformat as nb
from nbclient import NotebookClient


ROOT = Path(__file__).resolve().parents[1]
START = """from pathlib import Path
import sys
ROOT = Path.cwd()
if not (ROOT / 'investigacion').is_dir():
    ROOT = ROOT.parent
sys.path.insert(0, str(ROOT))

import json
from collections import Counter
import pandas as pd
import matplotlib.pyplot as plt
from IPython.display import display
from investigacion import corpus
from investigacion.experimento import preprocessing, matrix
"""


PAGES = [
    ("01_Sample", [
        ("m", "# Sample\n\nSeleccionamos pares etiquetados que representan estados de controles de seguridad "
              "en APIs y servicios. Se registran fuentes, familias, lenguaje y criterio. "
              "Consulta el diccionario y la correspondencia CWE–OWASP en `data/semma`."),
        ("c", """raw = corpus.read()
clean = corpus.normalize(raw)
assert len(clean) >= 500 and sum(not item['target'] for item in clean) >= 100
frame = pd.DataFrame(clean)
display(pd.crosstab(frame.partition, frame.is_vulnerable))
display(pd.crosstab(frame.tipo_fuente, frame.language))
print("Proyectos por partición", frame.groupby('partition').project.nunique().to_dict())
print("Familias por partición", frame.groupby('partition').family.nunique().to_dict())
print("Registros descartados tras normalizar", len(raw) - len(clean))
assert frame.groupby('project').partition.nunique().max() == 1
assert frame.groupby('family').partition.nunique().max() == 1"""),
        ("m", "Los grupos sintéticos representan dominios de aplicación. La separación conserva juntos "
              "los pares y sus familias. El origen de cada fragmento y los límites de las etiquetas están en el diccionario."),
    ]),
    ("02_Explore", [
        ("m", "# Explore\n\nDistribuciones, controles, tamaños y calidad del corpus."),
        ("c", """raw = corpus.read()
clean = corpus.normalize(raw)
data = pd.DataFrame(clean)
info = corpus.describe(raw)
display(pd.DataFrame([info['longitud_caracteres']], index=['Longitud del fragmento']))
print("Duplicados textuales", info['duplicados_exactos'])
print("Campos requeridos faltantes", info['faltantes_requeridos'])
print("Etiquetas y particiones verificadas por corpus.normalize")
stats = Counter(feature for row in clean for feature in row['features'])
fig, axes = plt.subplots(2, 3, figsize=(14, 8), layout='constrained')
pd.Series(info['categorias']).sort_index().plot.bar(ax=axes[0, 0], color='#285484', title='Etiquetas OWASP')
pd.Series(info['clases']).plot.bar(ax=axes[0, 1], color='#285484', title='Balance global')
pd.Series(info['lenguajes_formatos']).plot.bar(ax=axes[0, 2], color='#285484', title='Lenguajes y formatos')
pd.Series(dict(stats.most_common(10))).sort_values().plot.barh(ax=axes[1, 0], color='#28766a', title='Frecuencia de señales')
pd.crosstab(data.partition, data.is_vulnerable, normalize='index').rename(columns={'0':'No vulnerable','1':'Vulnerable'}).plot.bar(ax=axes[1, 1], title='Proporción por partición')
axes[1, 2].hist(data.content.str.len(), bins=22, color='#28766a')
axes[1, 2].set_title('Longitud (caracteres)')
plt.show()"""),
        ("m", "Un registro multietiqueta cuenta en cada categoría aplicable. Las diferencias por lenguaje siguen el diseño "
              "de muestreo. El balance controlado ayuda a comparar modelos y puede diferir del de repositorios reales."),
    ]),
    ("03_Modify", [
        ("m", "# Modify\n\nLimpiamos comentarios, validamos etiquetas y duplicados y extraemos palabras, bigramas "
              "relaciones de clave–valor y señales de construcción de consultas. El vocabulario y el IDF se calculan en entrenamiento. "
              "La transformación aplica TF binaria, IDF suavizado y normalización L2."),
        ("c", """clean = corpus.normalize(corpus.read())
parts = {kind: [r for r in clean if r['partition'] == kind] for kind in corpus.PROJECTS}
pipeline = preprocessing(parts['train'])
for part, examples in parts.items():
    values = matrix(examples, pipeline)
    print(part, values.shape, 'densidad', round(values.nnz / (values.shape[0] * values.shape[1]), 4))
display(pd.DataFrame({'señal': pipeline['feature_names'][:16], 'IDF de entrenamiento': pipeline['idf'][:16]}))"""),
        ("m", "Los valores distintos de cero de la matriz se entregan en `evidencias/matriz-caracteristicas.csv`. No se aplicó sobremuestreo. "
              "El ajuste usa pesos balanceados por etiqueta binaria en regresión y bosque, ya que cada categoría individual es minoritaria."),
    ]),
    ("04_Model", [
        ("m", "# Model\n\nComparamos regresión logística y Random Forest con el mismo preprocesamiento. "
              "Usamos un clasificador binario por patrón y seleccionamos configuraciones mediante validación. "
              "Las salidas se asocian con el catálogo documentado."),
        ("c", """from investigacion.experimento import run
trial = run()
table = pd.DataFrame(trial['experimentos_validacion'])
display(table.sort_values(['f1_macro_owasp','fp'], ascending=[False,True]).reset_index(drop=True))
print('Modelo seleccionado', trial['seleccionado'])
print(trial['criterio'])
print('Huella del dataset', trial['hash_dataset'])"""),
        ("m", "El artefacto JSON incluye pesos o árboles, umbral, vocabulario e IDF. El exportador compara "
              "las predicciones portables con scikit-learn para una muestra antes de guardar los modelos."),
    ]),
    ("05_Assess", [
        ("m", "# Assess\n\nEvaluación independiente sobre las familias de prueba. Las maquetas de microservicios "
              "se evalúan por coincidencia de archivo, línea y categoría, con anotaciones separadas."),
        ("c", """evaluation = json.loads((ROOT / 'evidencias' / 'evaluacion.json').read_text(encoding='utf-8'))
algorithms = evaluation['algoritmos']
chosen = evaluation['seleccionado']
scores = pd.DataFrame({key: {part: item[part]['owasp']['macro_f1'] for part in ('train','validation','test')} for key, item in algorithms.items()})
display(scores.round(4))
display(pd.DataFrame(algorithms[chosen]['test']['owasp']['per_label']).T)
display(pd.DataFrame({key: {metric: value[metric] for metric in ('tp','fp','fn','precision','recall','f1')} for key, value in evaluation['proyectos_reservados'].items()}).T)
print('Categorías sin evaluación', algorithms[chosen]['test']['categorias_no_evaluadas'])
selected_test = algorithms[chosen]['test']
matrix_binary = selected_test['binary']['per_label']['vulnerable']['matrix']
fig, ax = plt.subplots(1, 2, figsize=(11, 4), layout='constrained')
scores.plot.bar(ax=ax[0], ylim=(0,1), ylabel='F1 macro OWASP', title='Desempeño por partición')
ax[1].imshow(matrix_binary, cmap='Blues', alpha=.55)
ax[1].set_xticks([0,1], ['No vulnerable','Vulnerable'])
ax[1].set_yticks([0,1], ['No vulnerable','Vulnerable'])
ax[1].set(xlabel='Predicción', ylabel='Referencia', title='Matriz binaria en prueba')
for i in range(2):
    for j in range(2):
        ax[1].text(j, i, str(matrix_binary[i][j]), ha='center', va='center')
plt.show()
display(pd.DataFrame(selected_test['errores']))
for name, result in evaluation['proyectos_reservados'].items():
    print(name, 'falsos positivos:', result['falsos_positivos'], 'falsos negativos:', result['falsos_negativos'])"""),
        ("m", "La selección se decide con validación y la prueba se usa para informar el rendimiento. Los distintos "
              "resultados de las maquetas reservadas muestran sensibilidad a formulaciones nuevas. "
              "Los datos controlados limitan la extrapolación de las métricas al software en producción."),
    ]),
]


def main():
    output = ROOT / "notebooks"
    output.mkdir(exist_ok=True)
    for name, parts in PAGES:
        cells = [nb.v4.new_code_cell(START)]
        cells.extend((nb.v4.new_markdown_cell if kind == "m" else nb.v4.new_code_cell)(source)
                     for kind, source in parts)
        book = nb.v4.new_notebook(cells=cells, metadata={
            "kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
            "language_info": {"name": "python", "file_extension": ".py"},
        })
        NotebookClient(book, timeout=180, kernel_name="python3",
                       resources={"metadata": {"path": str(ROOT)}}).execute()
        nb.write(book, output / f"{name}.ipynb")
        print(name)


if __name__ == "__main__":
    main()
