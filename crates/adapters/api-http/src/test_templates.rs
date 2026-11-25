//! Bundled test PDFs (`testdata/pdf`) and the built-in test certificate used when an entity has none.

/// A bundled PDF (`testdata/pdf`): the agent's synthetic test files plus the SGD's real templates (`sgd-*`).
pub(crate) struct Template {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub pages: u32,
    /// Negative case: the right outcome is a clear rejection, not a signed PDF.
    pub rejected: bool,
    pub bytes: &'static [u8],
}

macro_rules! pdf {
    ($file:literal) => {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../testdata/pdf/",
            $file
        ))
    };
}

pub(crate) const TEMPLATES: &[Template] = &[
    Template {
        id: "a4-1p",
        name: "A4 · 1 página",
        description: "Documento simple con cuadrícula y zonas de sello.",
        pages: 1,
        rejected: false,
        bytes: pdf!("a4-1p.pdf"),
    },
    Template {
        id: "a4-3p",
        name: "A4 · 3 páginas",
        description: "Varias páginas: prueba los modos primera, última, todas y lista.",
        pages: 3,
        rejected: false,
        bytes: pdf!("a4-3p.pdf"),
    },
    Template {
        id: "a4-form",
        name: "A4 · formulario",
        description: "PDF con campos de formulario (AcroForm) existentes.",
        pages: 1,
        rejected: false,
        bytes: pdf!("a4-form.pdf"),
    },
    Template {
        id: "a4-rotated",
        name: "A4 · rotada",
        description: "Página con /Rotate: el sello debe quedar derecho.",
        pages: 1,
        rejected: false,
        bytes: pdf!("a4-rotated.pdf"),
    },
    Template {
        id: "a4-utf8",
        name: "A4 · tildes y ñ",
        description: "Textos con acentos y ñ en el sello y los metadatos.",
        pages: 1,
        rejected: false,
        bytes: pdf!("a4-utf8.pdf"),
    },
    Template {
        id: "letter-1p",
        name: "Carta · 1 página",
        description: "Tamaño carta: posición del sello en otro formato.",
        pages: 1,
        rejected: false,
        bytes: pdf!("letter-1p.pdf"),
    },
    Template {
        id: "sgd-carta",
        name: "SGD · Carta",
        description: "Carta a un destinatario externo. Plantilla real del SGD: membrete, escudo de fondo y campos ${...} sin llenar.",
        pages: 1,
        rejected: false,
        bytes: pdf!("sgd-carta.pdf"),
    },
    Template {
        id: "sgd-informe",
        name: "SGD · Informe",
        description: "Informe de una unidad a otra. Plantilla real del SGD: membrete, escudo de fondo y campos ${...} sin llenar.",
        pages: 1,
        rejected: false,
        bytes: pdf!("sgd-informe.pdf"),
    },
    Template {
        id: "sgd-informe-tecnico",
        name: "SGD · Informe técnico",
        description: "Informe técnico con firma al pie. Plantilla real del SGD: membrete, escudo de fondo y campos ${...} sin llenar.",
        pages: 1,
        rejected: false,
        bytes: pdf!("sgd-informe-tecnico.pdf"),
    },
    Template {
        id: "sgd-memorandum",
        name: "SGD · Memorándum",
        description: "Memorándum a una unidad. Plantilla real del SGD: membrete, escudo de fondo y campos ${...} sin llenar.",
        pages: 1,
        rejected: false,
        bytes: pdf!("sgd-memorandum.pdf"),
    },
    Template {
        id: "sgd-memorandum-multiple",
        name: "SGD · Memorándum múltiple",
        description: "Memorándum a varias unidades: 2 páginas, prueba primera/última/todas. Plantilla real del SGD: membrete, escudo de fondo y campos ${...} sin llenar.",
        pages: 2,
        rejected: false,
        bytes: pdf!("sgd-memorandum-multiple.pdf"),
    },
    Template {
        id: "sgd-oficio",
        name: "SGD · Oficio",
        description: "Oficio a un destinatario externo. Plantilla real del SGD: membrete, escudo de fondo y campos ${...} sin llenar.",
        pages: 1,
        rejected: false,
        bytes: pdf!("sgd-oficio.pdf"),
    },
    Template {
        id: "sgd-oficio-multiple",
        name: "SGD · Oficio múltiple",
        description: "Oficio a varios destinatarios: 2 páginas, prueba primera/última/todas. Plantilla real del SGD: membrete, escudo de fondo y campos ${...} sin llenar.",
        pages: 2,
        rejected: false,
        bytes: pdf!("sgd-oficio-multiple.pdf"),
    },
    Template {
        id: "sgd-proveido",
        name: "SGD · Proveído",
        description: "Proveído de trámite. Plantilla real del SGD: membrete, escudo de fondo y campos ${...} sin llenar.",
        pages: 1,
        rejected: false,
        bytes: pdf!("sgd-proveido.pdf"),
    },
    Template {
        id: "sgd-solicitud",
        name: "SGD · Solicitud",
        description: "Solicitud dirigida a la institución. Plantilla real del SGD: membrete, escudo de fondo y campos ${...} sin llenar.",
        pages: 1,
        rejected: false,
        bytes: pdf!("sgd-solicitud.pdf"),
    },
    Template {
        id: "broken-xref",
        name: "Tabla xref dañada",
        description: "Prueba negativa: la tabla xref está dañada, así que la firma debe rechazarlo con un error claro en vez de firmar un archivo que habría que reparar.",
        pages: 1,
        rejected: true,
        bytes: pdf!("broken-xref.pdf"),
    },
];

/// Test signer (`testdata/pki/fir.p12`), issued by "Tramitedoc TEST Root CA - NO CONFIAR": never trusted in production.
pub(crate) const TEST_PFX: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../testdata/pki/fir.p12"
));
pub(crate) const TEST_PFX_PASSWORD: &str = "prueba123";
