import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate, useSearchParams } from 'react-router'
import {
  Alert,
  Avatar,
  Badge,
  Button,
  Card,
  Dialog,
  EmptyState,
  Field,
  Input,
  Loading,
  PageBody,
  PageHeader,
  SearchInput,
  SegmentedControl,
  Select,
  Switch,
  Tabs,
  Textarea,
  buildPluginConfigPath,
  errorMessage,
  formatRelative,
  toast,
  useCurrentProjectId,
  usePermission,
} from '@tasknexus/plugin-sdk'
import {
  formatBytes,
  providerDisplayLabel,
  registryApi,
  registryKeys,
  type RegistryAuthTokenResult,
  type RegistryRetentionRunResult,
  type RegistryTagItem,
} from '@/service/registry-api'

type RegistryTab = 'repositories' | 'retention' | 'webhooks' | 'audit'

export default function RegistryConsolePage() {
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const currentProjectId = useCurrentProjectId()
  const [searchParams, setSearchParams] = useSearchParams()

  const canPullToken = usePermission('container_registry.pull_token', currentProjectId)
  const canOperate = usePermission('container_registry.operate', currentProjectId)
  const canDelete = usePermission('container_registry.delete', currentProjectId)
  const canManage = usePermission('container_registry.manage')

  const [activeTab, setActiveTab] = useState<RegistryTab>(
    (searchParams.get('tab') as RegistryTab) || 'repositories',
  )
  const [selectedInstanceId, setSelectedInstanceId] = useState<number | null>(() => {
    const raw = searchParams.get('instanceId')
    return raw ? Number(raw) : null
  })
  const [selectedNamespace, setSelectedNamespace] = useState<string>(searchParams.get('namespace') || '')
  const [repoSearch, setRepoSearch] = useState('')
  const [selectedRepo, setSelectedRepo] = useState('')
  const [tagSearch, setTagSearch] = useState('')
  const [onlyK8sUsed, setOnlyK8sUsed] = useState(false)
  const [addressMode, setAddressMode] = useState<'public' | 'vpc'>('public')

  const [issuedToken, setIssuedToken] = useState<RegistryAuthTokenResult | null>(null)
  const [retagSource, setRetagSource] = useState<RegistryTagItem | null>(null)
  const [retagTargetName, setRetagTargetName] = useState('')

  const [pullSecretOpen, setPullSecretOpen] = useState(false)
  const [pullSecretCluster, setPullSecretCluster] = useState('')
  const [pullSecretNamespace, setPullSecretNamespace] = useState('default')
  const [pullSecretName, setPullSecretName] = useState('aliyun')
  const [pullSecretUseVpc, setPullSecretUseVpc] = useState(false)

  const [policyDialogOpen, setPolicyDialogOpen] = useState(false)
  const [policyName, setPolicyName] = useState('')
  const [policyRepoPattern, setPolicyRepoPattern] = useState('*')
  const [policyKeepLast, setPolicyKeepLast] = useState('20')
  const [policyKeepDays, setPolicyKeepDays] = useState('0')
  const [policyProtectedRegex, setPolicyProtectedRegex] = useState('^latest$, ^v\\d+\\..*, ^prod-.*')
  const [policySkipK8s, setPolicySkipK8s] = useState(true)
  const [retentionResult, setRetentionResult] = useState<RegistryRetentionRunResult | null>(null)

  const instancesQuery = useQuery({
    queryKey: registryKeys.instances(currentProjectId),
    queryFn: () => registryApi.listInstances(currentProjectId),
  })
  const instances = instancesQuery.data ?? []

  useEffect(() => {
    if (instances.length === 0) {
      return
    }
    if (!selectedInstanceId || !instances.some((item) => item.id === selectedInstanceId)) {
      const preferred = instances.find((item) => item.is_default) ?? instances[0]
      setSelectedInstanceId(preferred.id)
    }
  }, [instances, selectedInstanceId])

  const activeInstance = useMemo(
    () => instances.find((item) => item.id === selectedInstanceId),
    [instances, selectedInstanceId],
  )

  const namespacesQuery = useQuery({
    queryKey: registryKeys.namespaces(selectedInstanceId ?? 0, currentProjectId),
    queryFn: () => registryApi.listNamespaces(selectedInstanceId!, currentProjectId),
    enabled: Boolean(selectedInstanceId),
  })
  const namespaces = namespacesQuery.data?.namespaces ?? []

  useEffect(() => {
    if (!namespacesQuery.data) {
      return
    }
    const available = namespacesQuery.data.namespaces
    if (!selectedNamespace || (available.length > 0 && !available.includes(selectedNamespace))) {
      setSelectedNamespace(namespacesQuery.data.default_namespace || available[0] || '')
    }
  }, [namespacesQuery.data, selectedNamespace])

  useEffect(() => {
    if (!selectedInstanceId) {
      return
    }
    setSearchParams(
      {
        instanceId: String(selectedInstanceId),
        namespace: selectedNamespace,
        tab: activeTab,
      },
      { replace: true },
    )
  }, [selectedInstanceId, selectedNamespace, activeTab, setSearchParams])

  const repositoriesQuery = useQuery({
    queryKey: registryKeys.repositories(selectedInstanceId ?? 0, selectedNamespace, repoSearch, currentProjectId),
    queryFn: () => registryApi.listRepositories(selectedInstanceId!, selectedNamespace, repoSearch, currentProjectId),
    enabled: Boolean(selectedInstanceId && selectedNamespace && activeTab === 'repositories'),
  })
  const repositories = repositoriesQuery.data ?? []

  useEffect(() => {
    if (repositories.length === 0) {
      setSelectedRepo('')
      return
    }
    if (!selectedRepo || !repositories.some((item) => item.name === selectedRepo)) {
      setSelectedRepo(repositories[0].name)
    }
  }, [repositories, selectedRepo])

  const tagsQuery = useQuery({
    queryKey: registryKeys.tags(selectedInstanceId ?? 0, selectedNamespace, selectedRepo, currentProjectId),
    queryFn: () => registryApi.listTags(selectedInstanceId!, selectedNamespace, selectedRepo, currentProjectId),
    enabled: Boolean(selectedInstanceId && selectedNamespace && selectedRepo && activeTab === 'repositories'),
  })

  const k8sIntegrationQuery = useQuery({
    queryKey: registryKeys.k8sIntegration(),
    queryFn: () => registryApi.getK8sIntegration(),
  })

  const policiesQuery = useQuery({
    queryKey: registryKeys.retentionPolicies(selectedInstanceId),
    queryFn: () => registryApi.listRetentionPolicies(selectedInstanceId),
    enabled: activeTab === 'retention',
  })

  const webhooksQuery = useQuery({
    queryKey: registryKeys.webhookRules(),
    queryFn: () => registryApi.listWebhookRules(),
    enabled: activeTab === 'webhooks',
  })

  const auditQuery = useQuery({
    queryKey: registryKeys.auditLogs(selectedInstanceId, currentProjectId),
    queryFn: () => registryApi.listAuditLogs(selectedInstanceId, currentProjectId),
    enabled: activeTab === 'audit',
  })

  const refreshAll = () => {
    void queryClient.invalidateQueries({ queryKey: registryKeys.all })
  }

  const issueTokenMutation = useMutation({
    mutationFn: () => registryApi.issueAuthToken(selectedInstanceId!, currentProjectId),
    onSuccess: (data) => setIssuedToken(data),
    onError: (error) => toast.error(errorMessage(error, '签发临时登录凭据失败。')),
  })

  const retagMutation = useMutation({
    mutationFn: () =>
      registryApi.retagImage(
        selectedInstanceId!,
        selectedNamespace,
        selectedRepo,
        retagSource!.tag,
        retagTargetName.trim(),
        currentProjectId,
      ),
    onSuccess: (data) => {
      toast.success(`已完成零下载 Retag：${data.target_image_uri}`)
      setRetagSource(null)
      setRetagTargetName('')
      refreshAll()
    },
    onError: (error) => toast.error(errorMessage(error, 'Retag 失败。')),
  })

  const deleteTagMutation = useMutation({
    mutationFn: (tagName: string) =>
      registryApi.deleteTag(selectedInstanceId!, selectedNamespace, selectedRepo, tagName, currentProjectId),
    onSuccess: (_, tagName) => {
      toast.success(`已删除镜像 Tag：${tagName}`)
      refreshAll()
    },
    onError: (error) => toast.error(errorMessage(error, '删除镜像 Tag 失败。')),
  })

  const syncPullSecretMutation = useMutation({
    mutationFn: () =>
      registryApi.syncK8sPullSecret(
        selectedInstanceId!,
        {
          cluster: pullSecretCluster,
          namespace: pullSecretNamespace.trim() || 'default',
          secret_name: pullSecretName.trim() || 'aliyun',
          use_vpc: pullSecretUseVpc,
        },
        currentProjectId,
      ),
    onSuccess: (result) => {
      toast.success(`已${result.operation === 'created' ? '创建' : '更新'} K8s 密钥 ${result.secret_name}。`)
      setPullSecretOpen(false)
    },
    onError: (error) => toast.error(errorMessage(error, '同步 K8s PullSecret 失败。')),
  })

  const createPolicyMutation = useMutation({
    mutationFn: () =>
      registryApi.createRetentionPolicy({
        name: policyName.trim(),
        instance: selectedInstanceId!,
        namespace: selectedNamespace,
        repository_pattern: policyRepoPattern.trim() || '*',
        keep_last_count: Number(policyKeepLast) || 20,
        keep_days: Number(policyKeepDays) || 0,
        protected_tag_patterns: policyProtectedRegex
          .split(/[\n,]+/)
          .map((item) => item.trim())
          .filter(Boolean),
        skip_k8s_active: policySkipK8s,
      }),
    onSuccess: () => {
      toast.success('镜像保留清理策略已创建。')
      setPolicyDialogOpen(false)
      setPolicyName('')
      refreshAll()
    },
    onError: (error) => toast.error(errorMessage(error, '创建清理策略失败。')),
  })

  const runPolicyMutation = useMutation({
    mutationFn: ({ policyId, dryRun }: { policyId: number; dryRun: boolean }) =>
      registryApi.runRetentionPolicy(policyId, dryRun),
    onSuccess: (result) => {
      setRetentionResult(result)
      toast.success(result.summary)
      refreshAll()
    },
    onError: (error) => toast.error(errorMessage(error, '执行清理策略失败。')),
  })

  const tags = tagsQuery.data?.items ?? []
  const filteredTags = useMemo(() => {
    const keyword = tagSearch.trim().toLowerCase()
    return tags.filter((item) => {
      if (onlyK8sUsed && !item.locked_by_k8s) {
        return false
      }
      if (!keyword) {
        return true
      }
      return item.tag.toLowerCase().includes(keyword) || item.digest.toLowerCase().includes(keyword)
    })
  }, [tags, tagSearch, onlyK8sUsed])

  const k8sLockedCount = useMemo(() => tags.filter((item) => item.locked_by_k8s).length, [tags])
  const k8sClusters = k8sIntegrationQuery.data?.clusters ?? []

  const copyText = async (text: string, label: string) => {
    await navigator.clipboard.writeText(text)
    toast.success(`已复制 ${label}。`)
  }

  if (instancesQuery.isLoading) {
    return (
      <PageBody>
        <Loading label="正在加载容器镜像源实例..." />
      </PageBody>
    )
  }

  if (instances.length === 0) {
    return (
      <div className="flex min-h-full flex-col">
        <PageHeader title="容器镜像中心" description="统一管理阿里云 ACR（个人版/企业版）与标准 OCI 容器镜像仓库" />
        <PageBody>
          <EmptyState
            icon="icon-[ri--box-3-line]"
            title="尚未接入容器镜像源实例"
            description="请前往插件配置页接入阿里云 ACR（个人版/企业版）或标准 OCI 镜像仓库。"
            action={
              canManage ? (
                <Button onClick={() => navigate(buildPluginConfigPath('container_registry'))}>
                  前往配置镜像源
                </Button>
              ) : undefined
            }
          />
        </PageBody>
      </div>
    )
  }

  return (
    <div className="flex min-h-full flex-col">
      <PageHeader
        title="容器镜像中心"
        description={
          activeInstance
            ? `${activeInstance.name} · ${providerDisplayLabel(activeInstance.provider)} · ${activeInstance.endpoint}`
            : '多源容器镜像仓库与发布治理中心'
        }
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <div className="w-52">
              <Select
                size="small"
                value={selectedInstanceId ?? ''}
                onChange={(value) => {
                  setSelectedInstanceId(Number(value))
                  setSelectedNamespace('')
                  setSelectedRepo('')
                }}
                options={instances.map((item) => ({ value: item.id, label: item.name }))}
                placeholder="选择镜像源实例"
              />
            </div>
            {activeInstance ? (
              <Badge
                tone={
                  activeInstance.provider === 'aliyun_acr_enterprise'
                    ? 'blue'
                    : activeInstance.provider === 'aliyun_acr_personal'
                      ? 'orange'
                      : 'gray'
                }
                size="small"
              >
                {providerDisplayLabel(activeInstance.provider)}
              </Badge>
            ) : null}
            <div className="w-40">
              <Select
                size="small"
                value={selectedNamespace}
                onChange={(value) => {
                  setSelectedNamespace(String(value))
                  setSelectedRepo('')
                }}
                options={namespaces.map((item) => ({ value: item, label: item }))}
                placeholder="命名空间"
              />
            </div>
            {canOperate && k8sIntegrationQuery.data?.k8s_available ? (
              <Button
                size="small"
                variant="secondary"
                onClick={() => {
                  setPullSecretCluster(k8sClusters[0]?.slug ?? '')
                  setPullSecretOpen(true)
                }}
              >
                同步 K8s PullSecret
              </Button>
            ) : null}
            {canPullToken ? (
              <Button size="small" loading={issueTokenMutation.isPending} onClick={() => issueTokenMutation.mutate()}>
                <span className="icon-[ri--key-2-line] mr-1 h-4 w-4" />
                签发临时登录凭据
              </Button>
            ) : null}
          </div>
        }
      >
        <Tabs
          value={activeTab}
          onChange={setActiveTab}
          items={[
            { value: 'repositories', label: '镜像仓库' },
            { value: 'retention', label: '清理保留策略' },
            { value: 'webhooks', label: 'Push Webhook 触发器' },
            { value: 'audit', label: '操作审计' },
          ]}
        />
      </PageHeader>

      <PageBody>
        <div className="flex flex-col gap-4">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4">
            <Card className="p-4">
              <div className="text-xs text-text-tertiary">当前命名空间仓库数</div>
              <div className="mt-2 flex items-baseline justify-between">
                <span className="text-2xl font-semibold tabular-nums text-text-primary">{repositories.length}</span>
                <span className="text-xs text-text-tertiary">{selectedNamespace || '-'}</span>
              </div>
            </Card>
            <Card className="p-4">
              <div className="text-xs text-text-tertiary">当前仓库 Tag 数量</div>
              <div className="mt-2 flex items-baseline justify-between">
                <span className="text-2xl font-semibold tabular-nums text-text-primary">{tags.length}</span>
                <span className="truncate text-xs text-text-secondary">{selectedRepo || '-'}</span>
              </div>
            </Card>
            <Card className="p-4">
              <div className="text-xs text-text-tertiary">K8s 线上在用镜像</div>
              <div className="mt-2 flex items-baseline justify-between">
                <span className="text-2xl font-semibold tabular-nums text-text-primary">{k8sLockedCount}</span>
                <Badge tone={k8sLockedCount > 0 ? 'green' : 'gray'} size="small">
                  {k8sIntegrationQuery.data?.k8s_available ? '防误删保护已启用' : '未联动 K8s'}
                </Badge>
              </div>
            </Card>
            <Card className="p-4">
              <div className="text-xs text-text-tertiary">最新推送版本</div>
              <div className="mt-2 flex items-baseline justify-between gap-2">
                <span className="truncate text-base font-semibold text-text-primary">{tags[0]?.tag || '--'}</span>
                <span className="shrink-0 text-xs tabular-nums text-text-tertiary">
                  {tags[0]?.pushed_at ? formatRelative(tags[0].pushed_at) : '-'}
                </span>
              </div>
            </Card>
          </div>

          {activeTab === 'repositories' ? (
            <Card className="grid grid-cols-1 overflow-hidden lg:grid-cols-12">
              <div className="border-b border-divider-regular p-3 lg:col-span-3 lg:border-b-0 lg:border-r">
                <SearchInput value={repoSearch} onChange={setRepoSearch} placeholder="搜索仓库名..." />
                <div className="mt-3 flex max-h-[540px] flex-col gap-1 overflow-auto">
                  {repositoriesQuery.isLoading ? (
                    <Loading label="加载仓库..." />
                  ) : repositories.length === 0 ? (
                    <div className="py-8 text-center text-xs text-text-tertiary">当前命名空间下暂无镜像仓库</div>
                  ) : (
                    repositories.map((repo) => (
                      <button
                        key={repo.name}
                        type="button"
                        onClick={() => setSelectedRepo(repo.name)}
                        className={`flex items-center justify-between rounded-lg px-3 py-2 text-left text-xs transition-colors ${
                          repo.name === selectedRepo
                            ? 'bg-state-accent-active font-medium text-text-accent'
                            : 'text-text-primary hover:bg-background-default-hover'
                        }`}
                      >
                        <span className="truncate">{repo.name}</span>
                        <span className="icon-[ri--arrow-right-s-line] h-4 w-4 shrink-0 opacity-60" />
                      </button>
                    ))
                  )}
                </div>
              </div>

              <div className="flex flex-col lg:col-span-9">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-divider-regular px-4 py-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <code className="rounded bg-background-section px-2.5 py-1 font-mono text-xs text-text-primary">
                      {activeInstance
                        ? `${
                            addressMode === 'vpc' && activeInstance.vpc_endpoint
                              ? activeInstance.vpc_endpoint
                              : activeInstance.endpoint
                          }/${selectedNamespace}/${selectedRepo || '*'}`
                        : '-'}
                    </code>
                    {activeInstance?.vpc_endpoint ? (
                      <SegmentedControl
                        size="small"
                        value={addressMode}
                        onChange={setAddressMode}
                        options={[
                          { value: 'public', label: '公网' },
                          { value: 'vpc', label: 'VPC 内网' },
                        ]}
                      />
                    ) : null}
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <Switch size="sm" checked={onlyK8sUsed} onChange={setOnlyK8sUsed} label="仅看 K8s 在用" />
                    <div className="w-48">
                      <SearchInput value={tagSearch} onChange={setTagSearch} placeholder="搜索 Tag / Digest..." />
                    </div>
                  </div>
                </div>

                {tagsQuery.isLoading ? (
                  <div className="p-8">
                    <Loading label="正在拉取镜像 Tag 列表..." />
                  </div>
                ) : filteredTags.length === 0 ? (
                  <div className="p-8">
                    <EmptyState icon="icon-[ri--price-tag-3-line]" title="暂无匹配的镜像 Tag" />
                  </div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full border-collapse text-left text-xs">
                      <thead>
                        <tr className="border-b border-divider-regular bg-background-section text-text-tertiary">
                          <th className="px-4 py-2.5 font-medium">Tag 名称</th>
                          <th className="px-4 py-2.5 font-medium">Digest</th>
                          <th className="px-4 py-2.5 font-medium">大小</th>
                          <th className="px-4 py-2.5 font-medium">K8s 线上引用</th>
                          <th className="px-4 py-2.5 font-medium">推送时间</th>
                          <th className="px-4 py-2.5 text-right font-medium">操作</th>
                        </tr>
                      </thead>
                      <tbody>
                        {filteredTags.map((tagItem) => {
                          const pullUri =
                            addressMode === 'vpc' && tagItem.vpc_image_uri
                              ? tagItem.vpc_image_uri
                              : tagItem.image_uri
                          return (
                            <tr
                              key={tagItem.tag}
                              className="border-b border-divider-subtle hover:bg-background-default-hover"
                            >
                              <td className="px-4 py-3">
                                <button
                                  type="button"
                                  className="font-medium text-text-primary hover:text-text-accent"
                                  onClick={() =>
                                    navigate(
                                      `/container-registry/instances/${selectedInstanceId}/repositories/${encodeURIComponent(
                                        selectedNamespace,
                                      )}/${encodeURIComponent(selectedRepo)}/tags/${encodeURIComponent(tagItem.tag)}`,
                                    )
                                  }
                                >
                                  {tagItem.tag}
                                </button>
                              </td>
                              <td className="px-4 py-3 font-mono text-text-secondary">
                                {tagItem.digest ? tagItem.digest.slice(0, 19) : '-'}
                              </td>
                              <td className="px-4 py-3 tabular-nums text-text-primary">
                                {tagItem.size_bytes > 0 ? formatBytes(tagItem.size_bytes) : '-'}
                              </td>
                              <td className="px-4 py-3">
                                {tagItem.k8s_references.length > 0 ? (
                                  <div className="flex flex-wrap gap-1">
                                    {tagItem.k8s_references.slice(0, 2).map((ref) => (
                                      <Badge
                                        key={`${ref.cluster_slug}-${ref.namespace}-${ref.name}`}
                                        tone="green"
                                        size="small"
                                      >
                                        {ref.cluster_slug} / {ref.name}
                                      </Badge>
                                    ))}
                                  </div>
                                ) : (
                                  <span className="text-text-tertiary">无引用</span>
                                )}
                              </td>
                              <td className="px-4 py-3 tabular-nums text-text-tertiary">
                                {tagItem.pushed_at ? formatRelative(tagItem.pushed_at) : '-'}
                              </td>
                              <td className="px-4 py-3 text-right">
                                <div className="flex items-center justify-end gap-1">
                                  <Button
                                    size="small"
                                    variant="ghost"
                                    onClick={() => void copyText(`docker pull ${pullUri}`, 'Pull 命令')}
                                  >
                                    复制
                                  </Button>
                                  {canOperate ? (
                                    <Button
                                      size="small"
                                      variant="ghost"
                                      onClick={() => {
                                        setRetagSource(tagItem)
                                        setRetagTargetName('')
                                      }}
                                    >
                                      Retag
                                    </Button>
                                  ) : null}
                                  {canDelete ? (
                                    <Button
                                      size="small"
                                      variant="ghost"
                                      tone="destructive"
                                      disabled={tagItem.locked_by_k8s}
                                      onClick={() => deleteTagMutation.mutate(tagItem.tag)}
                                    >
                                      {tagItem.locked_by_k8s ? '已锁定' : '删除'}
                                    </Button>
                                  ) : null}
                                </div>
                              </td>
                            </tr>
                          )
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </Card>
          ) : null}

          {activeTab === 'retention' ? (
            <div className="flex flex-col gap-4">
              <Card className="overflow-hidden">
                <div className="flex items-center justify-between border-b border-divider-regular px-4 py-3">
                  <div>
                    <div className="text-sm font-semibold text-text-primary">安全镜像保留与清理策略</div>
                    <div className="text-xs text-text-tertiary">
                      支持 Dry-Run 预演并自动跳过受保护正则与 Kubernetes 线上在用镜像。
                    </div>
                  </div>
                  {canManage ? (
                    <Button size="small" onClick={() => setPolicyDialogOpen(true)}>
                      + 新增清理策略
                    </Button>
                  ) : null}
                </div>
                <div className="divide-y divide-divider-subtle">
                  {(policiesQuery.data ?? []).length === 0 ? (
                    <div className="p-8 text-center text-xs text-text-tertiary">暂无清理保留策略</div>
                  ) : (
                    (policiesQuery.data ?? []).map((policy) => (
                      <div key={policy.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
                        <div className="flex flex-col gap-1 text-xs">
                          <div className="flex items-center gap-2">
                            <span className="text-sm font-medium text-text-primary">{policy.name}</span>
                            <Badge tone="gray" size="small">
                              {policy.namespace}/{policy.repository_pattern}
                            </Badge>
                            {policy.skip_k8s_active ? (
                              <Badge tone="green" size="small">
                                自动跳过 K8s 在用镜像
                              </Badge>
                            ) : null}
                          </div>
                          <div className="text-text-secondary">
                            保留最近 {policy.keep_last_count} 个 Tag
                            {policy.keep_days > 0 ? ` · 保留最近 ${policy.keep_days} 天` : ''}
                            {policy.protected_tag_patterns.length > 0
                              ? ` · 保护正则：${policy.protected_tag_patterns.join(', ')}`
                              : ''}
                          </div>
                          {policy.last_run_summary ? (
                            <div className="text-text-tertiary">{policy.last_run_summary}</div>
                          ) : null}
                        </div>
                        <div className="flex items-center gap-1.5">
                          <Button
                            size="small"
                            variant="secondary"
                            loading={runPolicyMutation.isPending}
                            onClick={() => runPolicyMutation.mutate({ policyId: policy.id, dryRun: true })}
                          >
                            Dry-Run 预演
                          </Button>
                          {canDelete ? (
                            <Button
                              size="small"
                              tone="destructive"
                              loading={runPolicyMutation.isPending}
                              onClick={() => runPolicyMutation.mutate({ policyId: policy.id, dryRun: false })}
                            >
                              执行清理
                            </Button>
                          ) : null}
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </Card>

              {retentionResult ? (
                <Card className="p-4">
                  <Alert
                    tone={retentionResult.dry_run ? 'info' : 'success'}
                    title={`${retentionResult.policy_name} · ${retentionResult.dry_run ? 'Dry-Run 预演结果' : '清理执行结果'}`}
                  >
                    {retentionResult.summary}
                  </Alert>
                </Card>
              ) : null}
            </div>
          ) : null}

          {activeTab === 'webhooks' ? (
            <Card className="overflow-hidden">
              <div className="border-b border-divider-regular px-4 py-3 text-sm font-semibold text-text-primary">
                Push Webhook 自动触发规则
              </div>
              <div className="divide-y divide-divider-subtle">
                {(webhooksQuery.data ?? []).length === 0 ? (
                  <div className="p-8 text-center text-xs text-text-tertiary">
                    暂无 Push Webhook 规则，可在阿里云 ACR 触发器中配置回调地址自动拉起 TaskNexus 发布工作流。
                  </div>
                ) : (
                  (webhooksQuery.data ?? []).map((rule) => (
                    <div key={rule.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs">
                      <div className="flex flex-col gap-1">
                        <div className="flex items-center gap-2">
                          <span className="text-sm font-medium text-text-primary">{rule.name}</span>
                          <Badge tone={rule.enabled ? 'green' : 'gray'} size="small">
                            {rule.enabled ? '启用中' : '已停用'}
                          </Badge>
                        </div>
                        <div className="text-text-secondary">
                          {rule.namespace || '*'}/{rule.repository_pattern} · Tag 正则{' '}
                          <code className="font-mono">{rule.tag_pattern}</code> → 工作流「{rule.workflow_name}」
                        </div>
                        <code className="font-mono text-text-tertiary">
                          {window.location.origin}
                          {rule.webhook_path}
                        </code>
                      </div>
                      <Button
                        size="small"
                        variant="secondary"
                        onClick={() =>
                          void copyText(`${window.location.origin}${rule.webhook_path}`, 'Webhook URL')
                        }
                      >
                        复制回调地址
                      </Button>
                    </div>
                  ))
                )}
              </div>
            </Card>
          ) : null}

          {activeTab === 'audit' ? (
            <Card className="overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-divider-regular bg-background-section text-text-tertiary">
                      <th className="px-4 py-2.5 font-medium">时间</th>
                      <th className="px-4 py-2.5 font-medium">操作人</th>
                      <th className="px-4 py-2.5 font-medium">来源</th>
                      <th className="px-4 py-2.5 font-medium">动作</th>
                      <th className="px-4 py-2.5 font-medium">摘要</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(auditQuery.data ?? []).map((log) => (
                      <tr key={log.id} className="border-b border-divider-subtle">
                        <td className="px-4 py-3 tabular-nums text-text-tertiary">{formatRelative(log.created_at)}</td>
                        <td className="px-4 py-3 text-text-primary">
                          <span className="inline-flex items-center gap-1.5">
                            {log.operator ? (
                              <Avatar
                                name={log.operator_name}
                                src={log.operator_avatar_url}
                                size={16}
                                className="rounded-full"
                              />
                            ) : null}
                            <span>{log.operator_name}</span>
                          </span>
                        </td>
                        <td className="px-4 py-3">
                          <Badge tone="gray" size="small">
                            {log.source}
                          </Badge>
                        </td>
                        <td className="px-4 py-3 font-medium text-text-primary">{log.action}</td>
                        <td className="px-4 py-3 text-text-secondary">{log.summary}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          ) : null}
        </div>
      </PageBody>

      <Dialog
        open={Boolean(issuedToken)}
        onOpenChange={(open) => {
          if (!open) {
            setIssuedToken(null)
          }
        }}
        title={issuedToken?.temporary ? '已签发 1 小时临时登录凭据' : '镜像源登录凭据'}
        width={640}
        footer={
          <div className="flex justify-end gap-2">
            <Button
              variant="secondary"
              onClick={() => {
                if (!issuedToken) {
                  return
                }
                const cmd = `echo '${issuedToken.token}' | docker login --username=${issuedToken.username} --password-stdin ${issuedToken.endpoint}`
                void copyText(cmd, 'docker login 命令')
              }}
            >
              复制登录命令
            </Button>
            <Button onClick={() => setIssuedToken(null)}>关闭</Button>
          </div>
        }
      >
        {issuedToken ? (
          <div className="flex flex-col gap-3 text-xs">
            <Alert tone="info" title="安全提示">
              {issuedToken.temporary
                ? `该令牌为阿里云短期临时凭据（过期时间：${issuedToken.expires_at || '约 1 小时后'}），请使用 --password-stdin 登录。`
                : '当前实例未配置 RAM AK/SK，返回的是标准 Registry 登录凭据。'}
            </Alert>
            <Field label="登录命令">
              <Textarea
                mono
                rows={3}
                readOnly
                value={`echo '${issuedToken.token}' | docker login --username=${issuedToken.username} --password-stdin ${issuedToken.endpoint}`}
              />
            </Field>
          </div>
        ) : null}
      </Dialog>

      <Dialog
        open={Boolean(retagSource)}
        onOpenChange={(open) => {
          if (!open) {
            setRetagSource(null)
          }
        }}
        title={`零下载 Retag · ${selectedRepo}:${retagSource?.tag ?? ''}`}
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setRetagSource(null)}>
              取消
            </Button>
            <Button
              loading={retagMutation.isPending}
              disabled={!retagTargetName.trim()}
              onClick={() => retagMutation.mutate()}
            >
              确认打标
            </Button>
          </div>
        }
      >
        <Field label="目标新 Tag" required>
          <Input
            value={retagTargetName}
            onChange={(event) => setRetagTargetName(event.target.value)}
            placeholder="例如：release-v2.15.0"
          />
        </Field>
      </Dialog>

      <Dialog
        open={pullSecretOpen}
        onOpenChange={setPullSecretOpen}
        title="同步 K8s 镜像拉取密钥（imagePullSecret）"
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setPullSecretOpen(false)}>
              取消
            </Button>
            <Button loading={syncPullSecretMutation.isPending} onClick={() => syncPullSecretMutation.mutate()}>
              立即同步
            </Button>
          </div>
        }
      >
        <div className="flex flex-col gap-3">
          <Field label="目标 Kubernetes 集群" required>
            <Select
              value={pullSecretCluster}
              onChange={(value) => setPullSecretCluster(String(value))}
              options={k8sClusters.map((cluster) => ({ value: cluster.slug, label: cluster.name }))}
            />
          </Field>
          <Field label="目标 K8s 命名空间" required>
            <Input
              value={pullSecretNamespace}
              onChange={(event) => setPullSecretNamespace(event.target.value)}
            />
          </Field>
          <Field label="Secret 名称" required>
            <Input value={pullSecretName} onChange={(event) => setPullSecretName(event.target.value)} />
          </Field>
          {activeInstance?.vpc_endpoint ? (
            <Switch
              checked={pullSecretUseVpc}
              onChange={setPullSecretUseVpc}
              label={`使用 VPC 内网地址（${activeInstance.vpc_endpoint}）`}
            />
          ) : null}
        </div>
      </Dialog>

      <Dialog
        open={policyDialogOpen}
        onOpenChange={setPolicyDialogOpen}
        title="新增镜像保留清理策略"
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setPolicyDialogOpen(false)}>
              取消
            </Button>
            <Button
              loading={createPolicyMutation.isPending}
              disabled={!policyName.trim()}
              onClick={() => createPolicyMutation.mutate()}
            >
              保存策略
            </Button>
          </div>
        }
      >
        <div className="flex flex-col gap-3">
          <Field label="策略名称" required>
            <Input
              value={policyName}
              onChange={(event) => setPolicyName(event.target.value)}
              placeholder="例如：默认保留最近 20 个版本"
            />
          </Field>
          <Field label="仓库名匹配模式（支持 * 通配）">
            <Input value={policyRepoPattern} onChange={(event) => setPolicyRepoPattern(event.target.value)} />
          </Field>
          <div className="grid grid-cols-2 gap-3">
            <Field label="保留最近 Tag 数">
              <Input
                type="number"
                min={0}
                value={policyKeepLast}
                onChange={(event) => setPolicyKeepLast(event.target.value)}
              />
            </Field>
            <Field label="额外保留天数（0 不限）">
              <Input
                type="number"
                min={0}
                value={policyKeepDays}
                onChange={(event) => setPolicyKeepDays(event.target.value)}
              />
            </Field>
          </div>
          <Field label="受保护 Tag 正则（逗号分隔）">
            <Textarea
              mono
              rows={2}
              value={policyProtectedRegex}
              onChange={(event) => setPolicyProtectedRegex(event.target.value)}
            />
          </Field>
          <Switch
            checked={policySkipK8s}
            onChange={setPolicySkipK8s}
            label="自动跳过 Kubernetes 集群线上正在引用的镜像（防误删）"
          />
        </div>
      </Dialog>
    </div>
  )
}
