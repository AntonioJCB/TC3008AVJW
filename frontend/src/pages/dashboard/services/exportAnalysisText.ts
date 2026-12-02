import type { ClientData, Scan } from './clientData'
import { dnsControlsForFinding, missingEvaluatorExplanation, sourceCoverageAdvice } from './reportInterpretation'

const dateTime = (value: string | null) => value ? new Date(value).toLocaleString('es-MX') : 'No registrado'
const line = (label: string, value: string | number) => `${label}: ${value}`

/** Construye un reporte legible del análisis seleccionado, sin consultar datos adicionales. */
export function buildAnalysisText(data: ClientData, scan: Scan): string {
  const risk = data.risks.find((item) => item.escaneo_id === scan.id)
  const coverage = risk?.cobertura?.infraestructura
  const assets = coverage?.activos ?? data.assets
  const sourceNames = new Map(data.sources.map((source) => [source.id, source.nombre]))
  const assetNames = new Map(data.assets.map((asset) => [asset.id, asset.valor]))
  const rules = new Map(data.rules.map((rule) => [rule.id, rule.codigo]))
  const lines: string[] = [
    'BAXTERSEC | REPORTE DEL ANÁLISIS',
    '================================',
    line('Organización', data.organization.nombre),
    line('Dominio principal', data.organization.dominio_principal),
    line('ID del análisis', scan.id),
    line('Estado', scan.estado),
    line('Inicio', dateTime(scan.iniciado_en)),
    line('Fin', dateTime(scan.finalizado_en)),
    '',
    'RIESGO',
    '------',
  ]
  if (risk) {
    lines.push(
      line('Puntaje global (0-100)', risk.puntaje_global),
      line('Infraestructura', risk.infraestructura),
      line('Identidad digital', risk.identidad_digital),
      line('Configuración', risk.configuracion),
      line('Fuga de datos', risk.fuga_de_datos),
      line('Resultado parcial', risk.es_parcial ? 'Sí' : 'No'),
      line('Fuentes faltantes', risk.fuentes_faltantes.join(', ') || 'Ninguna registrada'),
    )
    const missingEvaluators = risk.cobertura?.no_evaluadas?.filter((item) => item.motivo === 'sin_evaluador') ?? []
    if (missingEvaluators.length) {
      lines.push(line('Reglas sin evaluador (no aportan al puntaje)', missingEvaluators.map((item) => item.codigo).join(', ')))
      for (const item of missingEvaluators) if (missingEvaluatorExplanation(item.codigo)) lines.push(`  ${item.codigo}: ${missingEvaluatorExplanation(item.codigo)}`)
    }
  } else lines.push('No se guardó un puntaje para este análisis.')

  lines.push('', 'FUENTES', '-------')
  if (!data.sourceResults.length) lines.push('No hay ejecuciones de fuentes registradas.')
  for (const result of data.sourceResults) {
    lines.push(`${sourceNames.get(result.fuente_id) ?? result.fuente_id}: ${result.estado}${result.error ? ' (con incidencias)' : ''}`)
    lines.push(`  Observaciones generadas: ${result.observaciones_generadas}; nuevas: ${result.observaciones_nuevas}; duplicadas: ${result.observaciones_duplicadas}`)
    if (result.error) {
      lines.push(`  Error o limitación: ${result.error}`)
      const advice = sourceCoverageAdvice(sourceNames.get(result.fuente_id) ?? '', result.error)
      if (advice) lines.push(`  Acción sugerida: ${advice}`)
    }
  }

  lines.push('', 'ACTIVOS Y COBERTURA', '-------------------', line('Activos del inventario', data.assetCount))
  if (!coverage) lines.push('Este análisis no conserva un desglose de cobertura por activo.')
  if (!assets.length) lines.push(coverage ? 'No hay activos evaluados en el desglose de cobertura.' : 'No hay activos registrados.')
  for (const asset of assets) {
    lines.push(`- ${asset.valor}${'consultado' in asset ? ` | ${asset.consultado ? 'Consultado' : 'Sin consulta completada'}` : ''}`)
    if ('motivo' in asset && asset.motivo) lines.push(`  Limitación: ${asset.motivo}`)
  }
  if (coverage?.objetivos_pendientes.length) lines.push(line('Objetivos pendientes', coverage.objetivos_pendientes.join(', ')))

  lines.push('', 'HALLAZGOS', '----------', line('Total', data.findings.length))
  if (!data.findings.length) lines.push('No se registraron hallazgos para este análisis.')
  for (const finding of data.findings) {
    const code = rules.get(finding.regla_id ?? '') ?? 'Sin regla'
    lines.push(`- ${code} | ${finding.severidad} | ${finding.estado} | ${assetNames.get(finding.activo_id) ?? finding.activo_id}`)
    lines.push(`  Fuente: ${sourceNames.get(finding.fuente_id) ?? finding.fuente_id}; confianza: ${Math.round(finding.confianza * 100)}%`)
    if (code === 'CONF-003') for (const control of dnsControlsForFinding(finding, data.observations)) {
      lines.push(`  ${control.name}: ${control.issues.join(' ') || 'Sin verificación suficiente en este análisis.'}`)
    }
    if (finding.evidencia) lines.push(`  Evidencia: ${JSON.stringify(finding.evidencia)}`)
  }

  lines.push('', 'OBSERVACIONES', '--------------', line('Total', data.observations.length))
  if (!data.observations.length) lines.push('No se registraron observaciones para este análisis.')
  for (const observation of data.observations) {
    const detail = observation.datos?.valor ?? observation.datos?.ip ?? observation.datos?.cve
    lines.push(`- ${observation.atributo} | ${assetNames.get(observation.activo_id) ?? observation.activo_id} | ${sourceNames.get(observation.fuente_id) ?? observation.fuente_id}${detail == null ? '' : ` | ${String(detail)}`}`)
    if (observation.datos) lines.push(`  Datos: ${JSON.stringify(observation.datos)}`)
  }

  lines.push('', 'LIMITACIONES', '------------',
    'Los resultados reflejan las fuentes y el alcance autorizados en la fecha del análisis.',
    'Un resultado vacío o un puntaje cero no demuestra ausencia de vulnerabilidades.',
    'Una IP compartida relacionada por DNS no implica propiedad exclusiva del cliente.',
  )
  return lines.join('\r\n') + '\r\n'
}

