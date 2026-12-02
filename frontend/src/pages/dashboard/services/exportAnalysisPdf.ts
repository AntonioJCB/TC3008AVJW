import type { Content, TDocumentDefinitions } from 'pdfmake/interfaces'
import type { ClientData, Scan } from './clientData'
import { buildAnalysisText } from './exportAnalysisText'
import { reportFileName } from './reportFileName'

/** Prepara el documento con los datos del análisis seleccionado. */
export function buildAnalysisPdfDefinition(data: ClientData, scan: Scan): TDocumentDefinitions {
  const content: Content[] = []
  const limitations: Content[] = []
  const sections = new Set(['RIESGO', 'FUENTES', 'ACTIVOS Y COBERTURA', 'HALLAZGOS', 'OBSERVACIONES', 'LIMITACIONES'])
  for (const rawLine of buildAnalysisText(data, scan).split(/\r?\n/)) {
    const text = rawLine.trim()
    if (!text || /^[-=]{4,}$/.test(text)) continue
    const item: Content = text.startsWith('BAXTERSEC |') ? { text, style: 'title' }
      : sections.has(text) ? { text, style: 'section' }
        : { text: rawLine, style: rawLine.startsWith('- ') ? 'item' : 'body' }
    if (text === 'LIMITACIONES' || limitations.length) limitations.push(item)
    else content.push(item)
  }
  if (limitations.length) content.push({ stack: limitations, unbreakable: true })

  return {
    info: { title: `BaxterSec | ${data.organization.dominio_principal}`, subject: `Análisis ${scan.id}`, author: 'BaxterSec' },
    pageSize: 'A4',
    pageMargins: [45, 52, 45, 48],
    defaultStyle: { font: 'Roboto', fontSize: 9, color: '#12303f', lineHeight: 1.22 },
    styles: {
      title: { fontSize: 17, bold: true, color: '#12303f', margin: [0, 0, 0, 16] },
      section: { fontSize: 11, bold: true, color: '#9b692e', margin: [0, 16, 0, 6] },
      item: { margin: [8, 2, 0, 2] },
      body: { margin: [0, 2, 0, 2] },
    },
    footer: (page, pages) => ({ text: `BaxterSec  ·  ${page} / ${pages}`, alignment: 'right', color: '#617682', fontSize: 8, margin: [0, 0, 45, 0] }),
    content,
  }
}

/** Genera y descarga el PDF paginado con fuente compatible con español. */
export async function exportAnalysisToPdf(data: ClientData, scan: Scan): Promise<void> {
  const [pdfModule, fontModule] = await Promise.all([
    import('pdfmake/build/pdfmake'),
    import('pdfmake/build/vfs_fonts'),
  ])
  const pdfMake = pdfModule.default
  pdfMake.addVirtualFileSystem(fontModule.default)
  const blob = await pdfMake.createPdf(buildAnalysisPdfDefinition(data, scan)).getBlob()
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = reportFileName(data.organization.dominio_principal, scan, 'pdf')
  document.body.appendChild(link)
  link.click()
  link.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 60_000)
}
