# testdata

Material de prueba copiado de `tramitedoc-agent/testdata` (sin valor legal):

- `pki/`: certificado de firma de prueba (`fir.p12`, contraseña `prueba123`), su clave y la raíz
  `root-ca.pem`. Las pruebas de Zitadel firman JWT con `fir.key.pem`.
- `pdf/`: los 7 PDF de prueba con cuadrícula y zonas de sello, y las 9 plantillas reales del SGD
  (`sgd-*.pdf`); los mismos del agente.

Si cambian en el agente, copiarlos de nuevo para que ambos repositorios prueben lo mismo.
- `docx/`: `minimal.docx` (DOCX mínimo válido: `[Content_Types].xml`, `_rels/.rels`,
  `word/document.xml`) y `not-word.zip` (ZIP sin `word/document.xml`), para las plantillas del SGD.
  Generados con `zipfile` de Python; propios de este repositorio.
