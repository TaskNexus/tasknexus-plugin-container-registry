import { http, listOf, type Paginated } from '@tasknexus/plugin-sdk'

export type RegistryProvider = 'aliyun_acr_personal' | 'aliyun_acr_enterprise' | 'oci_v2'

export type RegistryInstanceItem = {
  id: number
  name: string
  slug: string
  provider: RegistryProvider
  region_id: string
  instance_id: string
  endpoint: string
  vpc_endpoint: string
  default_namespace: string
  registry_username: string
  has_access_key: boolean
  has_registry_password: boolean
  verify_ssl: boolean
  is_default: boolean
  enabled: boolean
  description: string
  last_latency_ms: number | null
  last_checked_at: string | null
  last_status_message: string
  project_binding_count: number
  created_at: string
  updated_at: string
}

export type RegistryInstancePayload = {
  name: string
  slug: string
  provider: RegistryProvider
  region_id?: string
  instance_id?: string
  endpoint: string
  vpc_endpoint?: string
  default_namespace?: string
  access_key_id?: string
  access_key_secret?: string
  registry_username?: string
  registry_password?: string
  verify_ssl?: boolean
  is_default?: boolean
  enabled?: boolean
  description?: string
}

export type RegistryRepositoryItem = {
  namespace: string
  name: string
  full_name: string
  summary: string
  repo_type: string
  tag_immutability?: boolean
  updated_at: string
}

export type K8sWorkloadRef = {
  cluster_id: number
  cluster_slug: string
  cluster_name: string
  environment: string
  namespace: string
  kind: string
  name: string
  ready: string
  images: string[]
}

export type RegistryTagItem = {
  tag: string
  digest: string
  image_id: string
  size_bytes: number
  status: string
  pushed_at: string
  image_uri: string
  vpc_image_uri: string
  k8s_references: K8sWorkloadRef[]
  locked_by_k8s: boolean
}

export type RegistryLayerItem = {
  index: number
  instruction: string
  digest: string
  size_bytes: number
  ratio_percent: number
  empty_layer: boolean
}

export type RegistryScanSummary = {
  high: number
  medium: number
  low: number
  unknown: number
  total: number
}

export type RegistryTagDetail = {
  namespace: string
  repository: string
  tag: string
  image_uri: string
  vpc_image_uri: string
  digest: string
  media_type: string
  size_bytes: number
  platforms: string[]
  created_at: string
  labels: Record<string, string>
  env: string[]
  entrypoint: string[]
  cmd: string[]
  layers: RegistryLayerItem[]
  manifest: Record<string, unknown>
  scan_summary: RegistryScanSummary | null
  k8s_references: K8sWorkloadRef[]
  locked_by_k8s: boolean
}

export type RegistryAuthTokenResult = {
  endpoint: string
  vpc_endpoint: string
  username: string
  token: string
  temporary: boolean
  expires_at: string
}

export type RegistryProjectBindingItem = {
  id: number
  project: number
  project_name: string
  instance: number
  instance_name: string
  instance_slug: string
  instance_provider: RegistryProvider
  allowed_namespaces: string[]
  default_namespace: string
  created_at: string
  updated_at: string
}

export type RegistryRetentionPolicyItem = {
  id: number
  name: string
  instance: number
  instance_name: string
  instance_slug: string
  namespace: string
  repository_pattern: string
  keep_last_count: number
  keep_days: number
  protected_tag_patterns: string[]
  skip_k8s_active: boolean
  enabled: boolean
  last_run_at: string | null
  last_run_summary: string
  created_at: string
  updated_at: string
}

export type RegistryRetentionRunResult = {
  dry_run: boolean
  policy_id: number
  policy_name: string
  scanned_repositories: number
  candidates: Array<{ repository: string; tag: string; size_bytes: number; pushed_at: string }>
  deleted: Array<{ repository: string; tag: string; size_bytes: number; pushed_at: string }>
  skipped_k8s: Array<{ repository: string; tag: string; workloads: string[] }>
  skipped_protected: Array<{ repository: string; tag: string; reason: string }>
  reclaimable_bytes: number
  summary: string
}

export type RegistryWebhookRuleItem = {
  id: number
  name: string
  slug: string
  instance: number
  instance_name: string
  project: number
  project_name: string
  workflow: number
  workflow_name: string
  namespace: string
  repository_pattern: string
  tag_pattern: string
  has_secret: boolean
  webhook_path: string
  param_mapping: Record<string, string>
  enabled: boolean
  last_triggered_at: string | null
  last_trigger_status: string
  created_at: string
  updated_at: string
}

export type RegistryAuditLogItem = {
  id: number
  instance: number | null
  instance_slug: string
  project: number | null
  project_name: string
  operator: number | null
  operator_name: string
  operator_avatar_url?: string
  source: string
  task_id: number | null
  namespace: string
  repository: string
  tag: string
  action: string
  summary: string
  succeeded: boolean
  error_message: string
  created_at: string
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return '0 B'
  }
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let value = bytes
  let index = 0
  while (value >= 1024 && index < units.length - 1) {
    value /= 1024
    index += 1
  }
  return index === 0 ? `${Math.round(value)} B` : `${value.toFixed(value >= 100 ? 0 : 1)} ${units[index]}`
}

export function providerDisplayLabel(provider: RegistryProvider): string {
  if (provider === 'aliyun_acr_personal') {
    return '阿里云 ACR · 个人版'
  }
  if (provider === 'aliyun_acr_enterprise') {
    return '阿里云 ACR · 企业版 (EE)'
  }
  return '标准 OCI Registry'
}

export const registryKeys = {
  all: ['container-registry'] as const,
  instances: (projectId?: number | string | null) => ['container-registry', 'instances', projectId ?? 'all'] as const,
  namespaces: (instanceId: number, projectId?: number | string | null) =>
    ['container-registry', 'namespaces', instanceId, projectId ?? 'all'] as const,
  repositories: (instanceId: number, namespace: string, search: string, projectId?: number | string | null) =>
    ['container-registry', 'repositories', instanceId, namespace, search, projectId ?? 'all'] as const,
  tags: (instanceId: number, namespace: string, repository: string, projectId?: number | string | null) =>
    ['container-registry', 'tags', instanceId, namespace, repository, projectId ?? 'all'] as const,
  tagDetail: (
    instanceId: number,
    namespace: string,
    repository: string,
    tag: string,
    projectId?: number | string | null,
  ) => ['container-registry', 'tag-detail', instanceId, namespace, repository, tag, projectId ?? 'all'] as const,
  k8sIntegration: () => ['container-registry', 'k8s-integration'] as const,
  bindings: (projectId?: number | string | null) => ['container-registry', 'bindings', projectId ?? 'all'] as const,
  retentionPolicies: (instanceId?: number | null) =>
    ['container-registry', 'retention-policies', instanceId ?? 'all'] as const,
  webhookRules: () => ['container-registry', 'webhook-rules'] as const,
  auditLogs: (instanceId?: number | null, projectId?: number | string | null) =>
    ['container-registry', 'audit-logs', instanceId ?? 'all', projectId ?? 'all'] as const,
}

function buildParams(extra: Record<string, unknown>) {
  const params: Record<string, string | number | boolean> = {}
  for (const [key, value] of Object.entries(extra)) {
    if (value !== undefined && value !== null && value !== '') {
      params[key] = value as string | number | boolean
    }
  }
  return params
}

export const registryApi = {
  async listInstances(projectId?: number | string | null): Promise<RegistryInstanceItem[]> {
    const response = await http.get<RegistryInstanceItem[]>('/api/container-registry/instances/', {
      params: buildParams({ project_id: projectId }),
    })
    return response.data
  },

  async createInstance(payload: RegistryInstancePayload): Promise<RegistryInstanceItem> {
    const response = await http.post<RegistryInstanceItem>('/api/container-registry/instances/', payload)
    return response.data
  },

  async updateInstance(
    instanceId: number,
    payload: Partial<RegistryInstancePayload>,
  ): Promise<RegistryInstanceItem> {
    const response = await http.patch<RegistryInstanceItem>(
      `/api/container-registry/instances/${instanceId}/`,
      payload,
    )
    return response.data
  },

  async deleteInstance(instanceId: number): Promise<void> {
    await http.delete(`/api/container-registry/instances/${instanceId}/`)
  },

  async testInstance(instanceId: number): Promise<{
    connected: boolean
    latency_ms: number
    message: string
  }> {
    const response = await http.post(`/api/container-registry/instances/${instanceId}/test/`)
    return response.data
  },

  async issueAuthToken(
    instanceId: number,
    projectId?: number | string | null,
  ): Promise<RegistryAuthTokenResult> {
    const response = await http.post<RegistryAuthTokenResult>(
      `/api/container-registry/instances/${instanceId}/auth-token/`,
      { project_id: projectId },
    )
    return response.data
  },

  async listNamespaces(
    instanceId: number,
    projectId?: number | string | null,
  ): Promise<{ namespaces: string[]; default_namespace: string }> {
    const response = await http.get(`/api/container-registry/instances/${instanceId}/namespaces/`, {
      params: buildParams({ project_id: projectId }),
    })
    return response.data
  },

  async listRepositories(
    instanceId: number,
    namespace: string,
    search = '',
    projectId?: number | string | null,
  ): Promise<RegistryRepositoryItem[]> {
    const response = await http.get<{ items: RegistryRepositoryItem[] }>(
      `/api/container-registry/instances/${instanceId}/repositories/`,
      { params: buildParams({ namespace, search, project_id: projectId }) },
    )
    return response.data.items
  },

  async listTags(
    instanceId: number,
    namespace: string,
    repository: string,
    projectId?: number | string | null,
  ): Promise<{ k8s_available: boolean; items: RegistryTagItem[] }> {
    const response = await http.get(
      `/api/container-registry/instances/${instanceId}/repositories/${encodeURIComponent(
        namespace,
      )}/${encodeURIComponent(repository)}/tags/`,
      { params: buildParams({ project_id: projectId }) },
    )
    return response.data
  },

  async getTagDetail(
    instanceId: number,
    namespace: string,
    repository: string,
    tag: string,
    projectId?: number | string | null,
  ): Promise<RegistryTagDetail> {
    const response = await http.get<RegistryTagDetail>(
      `/api/container-registry/instances/${instanceId}/repositories/${encodeURIComponent(
        namespace,
      )}/${encodeURIComponent(repository)}/tags/${encodeURIComponent(tag)}/`,
      { params: buildParams({ project_id: projectId }) },
    )
    return response.data
  },

  async deleteTag(
    instanceId: number,
    namespace: string,
    repository: string,
    tag: string,
    projectId?: number | string | null,
  ): Promise<void> {
    await http.delete(
      `/api/container-registry/instances/${instanceId}/repositories/${encodeURIComponent(
        namespace,
      )}/${encodeURIComponent(repository)}/tags/${encodeURIComponent(tag)}/`,
      { params: buildParams({ project_id: projectId }) },
    )
  },

  async retagImage(
    instanceId: number,
    namespace: string,
    repository: string,
    sourceTag: string,
    targetTag: string,
    projectId?: number | string | null,
  ): Promise<{ target_image_uri: string; digest: string }> {
    const response = await http.post(
      `/api/container-registry/instances/${instanceId}/repositories/${encodeURIComponent(
        namespace,
      )}/${encodeURIComponent(repository)}/tags/${encodeURIComponent(sourceTag)}/retag/`,
      { target_tag: targetTag, project_id: projectId },
    )
    return response.data
  },

  async getK8sIntegration(): Promise<{
    k8s_available: boolean
    clusters: Array<{ id: number; name: string; slug: string; environment: string; default_namespace: string }>
  }> {
    const response = await http.get('/api/container-registry/k8s-integration/')
    return response.data
  },

  async syncK8sPullSecret(
    instanceId: number,
    payload: { cluster: string | number; namespace: string; secret_name: string; use_vpc: boolean },
    projectId?: number | string | null,
  ): Promise<{ cluster: string; namespace: string; secret_name: string; operation: string }> {
    const response = await http.post(`/api/container-registry/instances/${instanceId}/sync-k8s-secret/`, {
      ...payload,
      project_id: projectId,
    })
    return response.data
  },

  async listBindings(projectId?: number | string | null): Promise<RegistryProjectBindingItem[]> {
    const response = await http.get<RegistryProjectBindingItem[]>('/api/container-registry/bindings/', {
      params: buildParams({ project_id: projectId }),
    })
    return response.data
  },

  async createBinding(payload: {
    project: number
    instance: number
    allowed_namespaces: string[]
    default_namespace?: string
  }): Promise<RegistryProjectBindingItem> {
    const response = await http.post<RegistryProjectBindingItem>('/api/container-registry/bindings/', payload)
    return response.data
  },

  async deleteBinding(bindingId: number): Promise<void> {
    await http.delete(`/api/container-registry/bindings/${bindingId}/`)
  },

  async listRetentionPolicies(instanceId?: number | null): Promise<RegistryRetentionPolicyItem[]> {
    const response = await http.get<RegistryRetentionPolicyItem[]>('/api/container-registry/retention-policies/', {
      params: buildParams({ instance_id: instanceId }),
    })
    return response.data
  },

  async createRetentionPolicy(payload: {
    name: string
    instance: number
    namespace: string
    repository_pattern: string
    keep_last_count: number
    keep_days: number
    protected_tag_patterns: string[]
    skip_k8s_active: boolean
  }): Promise<RegistryRetentionPolicyItem> {
    const response = await http.post<RegistryRetentionPolicyItem>(
      '/api/container-registry/retention-policies/',
      payload,
    )
    return response.data
  },

  async deleteRetentionPolicy(policyId: number): Promise<void> {
    await http.delete(`/api/container-registry/retention-policies/${policyId}/`)
  },

  async runRetentionPolicy(policyId: number, dryRun: boolean): Promise<RegistryRetentionRunResult> {
    const response = await http.post<RegistryRetentionRunResult>(
      `/api/container-registry/retention-policies/${policyId}/run/`,
      { dry_run: dryRun },
    )
    return response.data
  },

  async listWebhookRules(): Promise<RegistryWebhookRuleItem[]> {
    const response = await http.get<RegistryWebhookRuleItem[]>('/api/container-registry/webhook-rules/')
    return response.data
  },

  async deleteWebhookRule(ruleId: number): Promise<void> {
    await http.delete(`/api/container-registry/webhook-rules/${ruleId}/`)
  },

  async listAuditLogs(
    instanceId?: number | null,
    projectId?: number | string | null,
  ): Promise<RegistryAuditLogItem[]> {
    const response = await http.get<Paginated<RegistryAuditLogItem> | RegistryAuditLogItem[]>(
      '/api/container-registry/audit-logs/',
      { params: buildParams({ instance_id: instanceId, project_id: projectId, page_size: 50 }) },
    )
    return listOf(response.data)
  },
}
