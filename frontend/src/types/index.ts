export type EventRecord = {
  id: number
  event_id: string
  timestamp: string | null
  source: string
  channel: string
  event_type: string
  computer: string
  user_name: string
  process_name: string
  command_line: string
  parent_process: string
  registry_path: string
  destination_ip: string
  process_id: string
  logon_id: string
  severity: string
  raw_data?: Record<string, unknown>
}

export type Alert = {
  id: number
  event_id: number
  title: string
  severity: string
  risk_score: number
  classification: string
  rule_hits: string[]
  explanation: string
  mitre_techniques: string[]
  findings?: Finding[]
  risk_explanation?: string
  status: string
  created_at: string | null
}

export type Finding = { origin?: string; rule_source?: string; rule_id?: string; name?: string; evidence?: string; matched_fields?: Record<string, string>; provenance?: Record<string, unknown>; mitre_techniques?: string[] }

export type Incident = {
  id: number
  incident_code: string
  title: string
  summary: string
  severity: string
  risk_score: number
  status: string
  created_at: string | null
  risk_explanation?: string
  events?: EventRecord[]
  affected_computer?: string
  related_alerts?: Alert[]
  techniques?: MitreItem[]
  explanations?: string[]
  users?: string[]
  source_ips?: string[]
  destination_ips?: string[]
  start_timestamp?: string | null
  end_timestamp?: string | null
  timeline?: { event: EventRecord; alert: Alert | null; techniques: MitreItem[]; evidence_ref: { event_db_id: number; event_id: string; timestamp: string | null } }[]
}

export type Stats = {
  events: number
  alerts: number
  high_risk: number
  critical: number
  incidents: number
}

export type MitreItem = {
  id: string
  name: string
  tactic: string
  description: string
}


export type DetectionResult = {
  title: string
  severity: string
  risk_score: number
  classification: string
  rule_hits: string[]
  explanation: string
  mitre_techniques: string[]
  ml_score: number
  rule_score: number
}

export type DemoChainItem = EventRecord & {
  synthetic: boolean
  detection: DetectionResult
}

export type DemoChain = {
  synthetic: boolean
  description: string
  events: DemoChainItem[]
}

export type WindowsCollectionInfo = { enabled: boolean; mode: 'native' | 'virtualbox' | 'disabled'; provider: string; source: string; requires_credentials: boolean; vm_name: string; username: string; elevated: boolean | null; unavailable_reason: string }
export type WindowsCollectionStatus = {
  job_id: string; stage: 'queued' | 'checking_vm' | 'collecting' | 'copying' | 'validating' | 'ingesting' | 'completed' | 'failed'
  status: 'running' | 'completed' | 'failed'; started_at: string; completed_at?: string; error?: string; collected?: number
  summary?: { accepted: number; rejected: number; duplicates: number; alerts_generated: number; incidents_created: number; status: string }
  channel_counts?: Record<string, number>; warnings?: string[]; elevated?: boolean; diagnostics?: Record<string, unknown>
}
