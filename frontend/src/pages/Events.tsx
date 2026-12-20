import { useEffect, useMemo, useState } from 'react'
import { api } from '../services/api'
import type { EventRecord, WindowsCollectionInfo, WindowsCollectionStatus } from '../types'
import PageTitle from '../components/PageTitle'
import Icon from '../components/Icon'
import './Events.css'

export default function Events() {
  const [events, setEvents] = useState<EventRecord[]>([])
  const [selected, setSelected] = useState<EventRecord | null>(null)
  const [message, setMessage] = useState('')
  const [query, setQuery] = useState('')
  const [collection, setCollection] = useState<WindowsCollectionInfo | null>(null)
  const [job, setJob] = useState<WindowsCollectionStatus | null>(null)
  const [showCredentials, setShowCredentials] = useState(false)
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const load = () => api.events().then(setEvents).catch(e => setMessage(String(e)))
  useEffect(() => { load(); api.windowsCollection().then(info => { setCollection(info); setUsername(info.username) }).catch(e => setMessage(String(e))) }, [])
  useEffect(() => {
    if (!job || job.status !== 'running') return
    const timer = window.setTimeout(() => api.windowsCollectionStatus(job.job_id).then(next => { setJob(next); if (next.status === 'completed') load() }).catch(e => setJob(current => current ? { ...current, stage: 'failed', status: 'failed', error: String(e) } : current)), 1200)
    return () => window.clearTimeout(timer)
  }, [job])
  async function ingest(file: File | undefined) { if (!file) return; try { const r = await api.ingest(file); setMessage(`${r.accepted} event(s) ingested successfully; ${r.rejected} rejected.`); load() } catch (e) { setMessage(String(e)) } }
  async function startCollection() {
    try {
      const result = await api.startWindowsCollection(username, password)
      setPassword('')
      setShowCredentials(false)
      setJob({ job_id: result.job_id, stage: 'queued', status: 'running', started_at: new Date().toISOString() })
    } catch (e) { setMessage(e instanceof Error ? e.message : String(e)) }
  }
  async function startNativeCollection() {
    try {
      const result = await api.startWindowsCollection('', '')
      setMessage('')
      setJob({ job_id: result.job_id, stage: 'queued', status: 'running', started_at: new Date().toISOString() })
    } catch (e) { setMessage(e instanceof Error ? e.message : String(e)) }
  }
  const filtered = useMemo(() => events.filter(e => `${e.event_type} ${e.event_id} ${e.process_name} ${e.computer} ${e.user_name} ${e.source}`.toLowerCase().includes(query.toLowerCase())), [events, query])
  return <>
    <PageTitle eyebrow="MONITOR / TELEMETRY" title="Event Explorer" description="Inspect normalized Windows telemetry and import JSON, CSV, or native EVTX event data." action={<label className="button primary"><Icon name="upload" size={14} /> Ingest logs<input hidden type="file" accept=".json,.csv,.evtx" onChange={e => ingest(e.target.files?.[0])}/></label>} />
    {message && <div className="info-box"><Icon name="check" size={14} /> {message}</div>}
    <section className="panel collection-panel">
      <div className="panel-head"><div><div className="section-eyebrow">WINDOWS LIVE COLLECTION</div><h3>{collection?.mode === 'native' ? 'Windows Host Collection' : 'Windows VM Collection'}</h3><p>Source: {collection?.source || 'Unavailable'} · Mode: {collection?.provider || 'Disabled'}. Runs one bounded snapshot (up to 150 events per channel), not continuous monitoring.</p></div><span className={`collection-state ${collection?.enabled ? 'ready' : 'disabled'}`}>{collection?.enabled ? 'AVAILABLE' : 'DISABLED'}</span></div>
      {collection && <div className="collection-meta">{collection.mode === 'native' ? <><span>Collection source <b>This Windows Computer</b></span><span>Credentials <b>Not required</b></span><span>Administrator <b>{collection.elevated ? 'Elevated' : 'Not elevated — protected channels may be unavailable'}</b></span></> : <><span>VM <b>{collection.vm_name}</b></span><span>Guest user <b>{collection.username}</b></span></>}{!collection.enabled && <span><b>{collection.unavailable_reason}</b></span>}</div>}
      <button className="button primary" disabled={!collection?.enabled || job?.status === 'running'} onClick={() => { setMessage(''); collection?.requires_credentials ? setShowCredentials(true) : startNativeCollection() }}><Icon name="server" size={14} /> {collection?.mode === 'native' ? 'Collect from This PC' : 'Collect from Windows VM'}</button>
      {job && <div className={job.status === 'failed' ? 'error-box collection-progress' : 'info-box collection-progress'}><Icon name={job.status === 'failed' ? 'close' : 'activity'} size={14} /><span><b>{job.stage.replace('_', ' ')}</b>{job.status === 'failed' ? ` — ${job.error}` : job.status === 'completed' ? ' — collection complete' : ' — collection in progress'}</span></div>}
      {job?.summary && <div className="collection-summary"><span><b>{job.collected ?? 0}</b> collected</span><span><b>{job.summary.accepted}</b> accepted</span><span><b>{job.summary.duplicates}</b> duplicates skipped</span><span><b>{job.summary.rejected}</b> rejected</span><span><b>{job.summary.alerts_generated}</b> alerts</span><span><b>{job.summary.incidents_created}</b> incidents</span><small>Completed {job.completed_at ? new Date(job.completed_at).toLocaleString() : 'now'}. Review Events, Alerts, or Incidents to investigate this snapshot.</small></div>}
      {job?.channel_counts && <div className="collection-summary">{Object.entries(job.channel_counts).map(([channel, count]) => <span key={channel}><b>{count}</b> {channel}</span>)}{job.warnings?.map(warning => <small key={warning}>{warning}</small>)}</div>}
    </section>
    <section className="panel table-panel"><div className="toolbar"><div className="search-box"><Icon name="search" size={14} /><input value={query} onChange={e => setQuery(e.target.value)} placeholder="Search event ID, process, host, user…" /></div><span className="toolbar-count">{filtered.length} events</span></div>
      <div className="table-wrap"><table><thead><tr><th>Timestamp</th><th>Event</th><th>Process</th><th>Host / user</th><th>Source</th><th /></tr></thead><tbody>{filtered.map(e => <tr key={e.id}><td><span className="mono">{e.timestamp ? new Date(e.timestamp).toLocaleString() : '—'}</span></td><td><strong>{e.event_type}</strong><small>{e.event_id}</small></td><td><span className="process-cell"><Icon name={e.process_name.toLowerCase().includes('powershell') ? 'terminal' : 'activity'} size={13} />{e.process_name || '—'}</span></td><td><strong>{e.computer}</strong><small>{e.user_name || '—'}</small></td><td>{e.source}</td><td><button className="icon-button" onClick={() => setSelected(e)} title="Inspect event"><Icon name="chevron" size={15} /></button></td></tr>)}</tbody></table></div>
    </section>
    {selected && <div className="drawer-backdrop" onClick={() => setSelected(null)}><aside className="drawer" onClick={e => e.stopPropagation()}><button className="drawer-close" onClick={() => setSelected(null)}><Icon name="close" size={18} /></button><div className="drawer-kicker">EVENT / {selected.event_id}</div><h3>{selected.event_type}</h3><div className="event-severity"><span className={`severity-dot ${selected.severity.toLowerCase()}`} />{selected.severity}</div><div className="kv"><b>Timestamp</b><span>{selected.timestamp ?? '—'}</span><b>Host</b><span>{selected.computer}</span><b>User</b><span>{selected.user_name || '—'}</span><b>Process</b><span>{selected.process_name || '—'}</span><b>Parent</b><span>{selected.parent_process || '—'}</span><b>PID</b><span>{selected.process_id || '—'}</span><b>Command</b><span className="mono">{selected.command_line || '—'}</span><b>Registry</b><span>{selected.registry_path || '—'}</span><b>Destination</b><span>{selected.destination_ip || '—'}</span></div></aside></div>}
    {showCredentials && <div className="drawer-backdrop" onClick={() => { setPassword(''); setShowCredentials(false) }}><section className="credential-dialog" role="dialog" aria-modal="true" aria-label="Windows VM credentials" onClick={e => e.stopPropagation()}><div className="drawer-kicker">WINDOWS LIVE COLLECTION</div><h3>Guest credentials</h3><p>Your password is used only for this collection request and is not stored.</p><label>Windows username<input value={username} onChange={e => setUsername(e.target.value)} autoComplete="username" /></label><label>Password<input type="password" value={password} onChange={e => setPassword(e.target.value)} autoComplete="current-password" autoFocus /></label><div className="credential-actions"><button className="button" onClick={() => { setPassword(''); setShowCredentials(false) }}>Cancel</button><button className="button primary" disabled={!password} onClick={startCollection}>Start Collection</button></div></section></div>}
  </>
}
