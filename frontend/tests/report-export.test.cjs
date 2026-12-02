const { test } = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const ts = require('typescript')
const ExcelJS = require('exceljs')

function load(file, dependencies, browser) {
  const source = fs.readFileSync(path.join(__dirname, `../src/pages/dashboard/services/${file}.ts`), 'utf8')
  const code = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText
  const exports = {}
  new Function('exports', 'require', 'Blob', 'URL', 'document', 'window', code)(
    exports, (name) => dependencies[name] ?? require(name), Blob, browser.url, browser.document, browser.window,
  )
  return exports
}

function browser() {
  const result = { blob: null, download: null, clicks: 0 }
  const link = { click() { result.clicks++ }, remove() {} }
  const url = { createObjectURL(blob) { result.blob = blob; return 'blob:report' }, revokeObjectURL() {} }
  const document = { createElement() { return link }, body: { appendChild() {} } }
  const window = { setTimeout() {} }
  Object.defineProperty(link, 'download', { set(value) { result.download = value } })
  return { result, url, document, window }
}

function fixture() {
  const scan = { id: '12345678-aaaa-bbbb-cccc-123456789012', estado: 'incompleto', iniciado_en: '2026-11-19T10:00:00Z', finalizado_en: '2026-11-19T10:02:00Z' }
  const risk = { escaneo_id: scan.id, puntaje_global: 12, infraestructura: 0, identidad_digital: 0, configuracion: 12, fuga_de_datos: 0, es_parcial: true, fuentes_faltantes: ['crt.sh'], cobertura: { infraestructura: { activos: [], objetivos_pendientes: [] }, no_evaluadas: [{ codigo: 'CONF-005', motivo: 'sin_evaluador' }] } }
  const data = {
    organization: { nombre: 'Prueba', dominio_principal: 'ejemplo.com' }, scans: [scan], scanCount: 1,
    assets: [{ id: 'asset', tipo: 'subdominio', valor: 'api.ejemplo.com', visto_primera_vez: scan.iniciado_en, visto_ultima_vez: scan.finalizado_en }], assetCount: 1,
    findings: [{ id: 'finding', escaneo_id: scan.id, activo_id: 'asset', fuente_id: 'source', regla_id: 'rule', severidad: 'media', estado: 'abierto', confianza: 0.9, evidencia: { aporte: 12, detalle: { problemas_dns: [{ code: 'SPF_ALLOW_ALL', message: 'SPF permite cualquier origen.', evaluable: true }] } } }], findingCount: 1,
    observations: [{ id: 'observation', activo_id: 'asset', fuente_id: 'source', atributo: 'resuelve_a', datos: { ip: '192.0.2.5' } }, { id: 'dns', activo_id: 'asset', fuente_id: 'source', atributo: 'info_host', datos: { tipo_evento: 'DNS_POSTURE', check: 'dmarc', estado: 'unverified' } }],
    sourceResults: [
      { fuente_id: 'source', estado: 'completado', error: null, observaciones_generadas: 1, observaciones_nuevas: 1, observaciones_duplicadas: 0 },
      { fuente_id: 'legacy', estado: 'fallido', error: 'Tiempo agotado', observaciones_generadas: 0, observaciones_nuevas: 0, observaciones_duplicadas: 0 },
    ],
    sources: [{ id: 'source', nombre: 'SpiderFoot', tipo_acceso: 'público' }, { id: 'legacy', nombre: 'Fuente antigua', tipo_acceso: 'público' }], rules: [{ id: 'rule', codigo: 'CONF-003' }],
    risks: [risk], latestFinishedScan: scan,
  }
  return { data, scan }
}

test('PDF downloads a readable report for the selected analysis', async () => {
  const b = browser()
  const fileName = load('reportFileName', {}, b)
  const interpretation = load('reportInterpretation', {}, b)
  const reportText = load('exportAnalysisText', { './reportInterpretation': interpretation }, b)
  const exports = load('exportAnalysisPdf', {
    './reportFileName': fileName,
    './exportAnalysisText': reportText,
  }, b)
  const { data, scan } = fixture()
  const definition = exports.buildAnalysisPdfDefinition(data, scan)
  const content = definition.content.flatMap(part => part.stack ?? [part]).map(part => part.text).join('\n')
  for (const value of [scan.id, 'ejemplo.com', 'Puntaje global (0-100): 12', 'Fuente antigua: fallido', 'CONF-003', 'CONF-005', 'SPF permite cualquier origen', 'DMARC: Sin verificación suficiente', '192.0.2.5', 'LIMITACIONES']) assert.ok(content.includes(value), value)
  await exports.exportAnalysisToPdf(data, scan)
  assert.equal(b.result.clicks, 1)
  assert.match(b.result.download, /ejemplo\.com_2026-11-19_12345678\.pdf$/)
  const bytes = Buffer.from(await b.result.blob.arrayBuffer())
  assert.ok(bytes.subarray(0, 5).equals(Buffer.from('%PDF-')))
  assert.ok(bytes.includes(Buffer.from('%%EOF')))
  assert.ok(bytes.length > 1000)
})

test('DNS interpretation keeps unverified controls separate from confirmed issues', () => {
  const b = browser()
  const { dnsControlsForFinding } = load('reportInterpretation', {}, b)
  const { data } = fixture()
  const controls = dnsControlsForFinding(data.findings[0], data.observations)
  assert.deepEqual(controls.map(item => item.name), ['SPF', 'DMARC'])
  assert.equal(controls[0].issues[0], 'SPF permite cualquier origen.')
  assert.equal(controls[1].unverified, true)
  assert.deepEqual(controls[1].issues, [])
})

test('Excel downloads a readable workbook for the selected analysis', async () => {
  const b = browser()
  const fileName = load('reportFileName', {}, b)
  const exports = load('exportOverview', {
    './reportFileName': fileName,
    './liveAdapters': { liveAssets: () => [{ id: 'asset', exposure: 'Parcial', findings: 1, sources: ['SpiderFoot'], historicalSources: [] }], liveFindings: () => [{ severity: 'medium', title: 'Hallazgo', asset: 'api.ejemplo.com', confidence: 90, status: 'Abierto', rule: 'CONF-006', sources: ['SpiderFoot'] }] },
    './sourcePolicy': { isActiveSource: name => name === 'SpiderFoot' },
  }, b)
  const { data, scan } = fixture()
  await exports.exportOverviewToExcel(data, scan)
  assert.equal(b.result.clicks, 1)
  assert.match(b.result.download, /ejemplo\.com_2026-11-19_12345678\.xlsx$/)
  const workbook = new ExcelJS.Workbook()
  await workbook.xlsx.load(Buffer.from(await b.result.blob.arrayBuffer()))
  assert.ok(workbook.getWorksheet('Resumen').getSheetValues().some(row => row?.includes(scan.id)))
  assert.equal(workbook.getWorksheet('Observaciones').getCell('D2').value, '192.0.2.5')
  assert.ok(workbook.getWorksheet('Fuentes').getSheetValues().some(row => row?.includes('Fuente antigua')))
})
