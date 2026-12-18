import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate, useParams } from 'react-router'
import {
  Badge,
  Button,
  Card,
  CodeEditor,
  Dialog,
  EmptyState,
  Field,
  Input,
  Loading,
  PageBody,
  PageHeader,
  SegmentedControl,
  Tabs,
  errorMessage,
  formatRelative,
  toast,
  useCurrentProjectId,
  usePermission,
} from '@tasknexus/plugin-sdk'
import { formatBytes, registryApi, registryKeys } from '@/service/registry-api'

type DetailTab = 'layers' | 'scan' | 'manifest'

export default function RegistryTagDetailPage() {
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const currentProjectId = useCurrentProjectId()
  const params = useParams<{
    instanceId: string
    namespace: string
    repository: string
    tag: string
  }>()

  const instanceId = Number(params.instanceId)
  const namespace = decodeURIComponent(params.namespace ?? '')
  const repository = decodeURIComponent(params.repository ?? '')
  const tag = decodeURIComponent(params.tag ?? '')

  const canOperate = usePermission('container_registry.operate', currentProjectId)
  const [addressMode, setAddressMode] = useState<'public' | 'vpc'>('public')
  const [activeTab, setActiveTab] = useState<DetailTab>('layers')
  const [retagOpen, setRetagOpen] = useState(false)
  const [targetTag, setTargetTag] = useState('')

  const detailQuery = useQuery({
    queryKey: registryKeys.tagDetail(instanceId, namespace, repository, tag, currentProjectId),
    queryFn: () => registryApi.getTagDetail(instanceId, namespace, repository, tag, currentProjectId),
    enabled: Boolean(instanceId && namespace && repository && tag),
  })

  const retagMutation = useMutation({
    mutationFn: () =>
      registryApi.retagImage(instanceId, namespace, repository, tag, targetTag.trim(), currentProjectId),
    onSuccess: (result) => {
      toast.success(`已完成零下载 Retag：${result.target_image_uri}`)
      setRetagOpen(false)
      setTargetTag('')
      void queryClient.invalidateQueries({ queryKey: registryKeys.all })
    },
    onError: (error) => toast.error(errorMessage(error, '零下载 Retag 失败。')),
  })

  if (detailQuery.isLoading) {
    return (
      <PageBody>
        <Loading label="正在拉取镜像 Manifest、Layers 体积拆解与 K8s 引用..." />
      </PageBody>
    )
  }

  const detail = detailQuery.data
  if (!detail) {
    return (
      <PageBody>
        <EmptyState
          icon="icon-[ri--error-warning-line]"
          title="未能加载镜像详情"
          description={detailQuery.error ? errorMessage(detailQuery.error) : '请确认目标镜像 Tag 是否存在。'}
          action={<Button onClick={() => navigate('/container-registry')}>返回镜像中心</Button>}
        />
      </PageBody>
    )
  }

  const activeUri =
    addressMode === 'vpc' && detail.vpc_image_uri ? detail.vpc_image_uri : detail.image_uri
  const pullCommand = `docker pull ${activeUri}`

  const handleCopy = async (text: string, label: string) => {
    await navigator.clipboard.writeText(text)
    toast.success(`已复制 ${label}。`)
  }

  return (
    <div className="flex min-h-full flex-col">
      <PageHeader
        title={`${repository}:${tag}`}
        description={`镜像中心 / ${namespace} / ${repository}`}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="small"
              variant="secondary"
              onClick={() =>
                navigate(
                  `/container-registry?instanceId=${instanceId}&namespace=${encodeURIComponent(namespace)}`,
                )
              }
            >
              返回列表
            </Button>
            {canOperate ? (
              <Button size="small" variant="secondary" onClick={() => setRetagOpen(true)}>
                零下载 Retag 晋升
              </Button>
            ) : null}
          </div>
        }
      />

      <PageBody>
        <div className="flex flex-col gap-4">
          <Card className="flex flex-wrap items-center justify-between gap-3 p-4">
            <div className="flex flex-wrap items-center gap-2">
              {detail.locked_by_k8s ? (
                <Badge tone="green" size="small">
                  <span className="icon-[ri--shield-check-line] mr-1 h-3.5 w-3.5" />
                  K8s 线上使用中 · 防误删锁定
                </Badge>
              ) : null}
              {detail.platforms.map((platform) => (
                <Badge key={platform} tone="gray" size="small">
                  {platform}
                </Badge>
              ))}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {detail.vpc_image_uri ? (
                <SegmentedControl
                  size="small"
                  value={addressMode}
                  onChange={setAddressMode}
                  options={[
                    { value: 'public', label: '公网地址' },
                    { value: 'vpc', label: 'VPC 内网' },
                  ]}
                />
              ) : null}
              <code className="rounded-lg border border-divider-regular bg-background-section px-3 py-1.5 font-mono text-xs text-text-primary">
                {pullCommand}
              </code>
              <Button size="small" variant="secondary" onClick={() => void handleCopy(pullCommand, 'Pull 命令')}>
                复制命令
              </Button>
            </div>
          </Card>

          <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
            <Card className="p-4 xl:col-span-7">
              <div className="mb-3 flex items-center justify-between">
                <span className="text-sm font-semibold text-text-primary">镜像元信息</span>
                <Badge tone="gray" size="small">
                  {detail.media_type.split('+')[0] || 'OCI Manifest'}
                </Badge>
              </div>
              <div className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-2">
                <div>
                  <div className="text-text-tertiary">Digest</div>
                  <div className="mt-1 truncate text-text-primary" title={detail.digest}>
                    {detail.digest || '-'}
                  </div>
                </div>
                <div>
                  <div className="text-text-tertiary">压缩体积</div>
                  <div className="mt-1 font-medium tabular-nums text-text-primary">
                    {formatBytes(detail.size_bytes)}
                  </div>
                </div>
                <div>
                  <div className="text-text-tertiary">系统与架构</div>
                  <div className="mt-1 text-text-primary">{detail.platforms.join(', ') || '-'}</div>
                </div>
                <div>
                  <div className="text-text-tertiary">镜像创建时间</div>
                  <div className="mt-1 tabular-nums text-text-primary">
                    {detail.created_at ? formatRelative(detail.created_at) : '-'}
                  </div>
                </div>
              </div>
            </Card>

            <Card className="flex flex-col justify-between p-4 xl:col-span-5">
              <div>
                <div className="mb-3 flex items-center justify-between">
                  <span className="text-sm font-semibold text-text-primary">
                    K8s 线上引用追踪 ({detail.k8s_references.length})
                  </span>
                  <Badge tone={detail.locked_by_k8s ? 'green' : 'gray'} size="small">
                    {detail.locked_by_k8s ? '已锁定' : '无线上引用'}
                  </Badge>
                </div>
                {detail.k8s_references.length === 0 ? (
                  <div className="rounded-lg bg-background-section p-3 text-xs text-text-tertiary">
                    当前未在已接入的 Kubernetes 集群工作负载中发现对该镜像的引用。
                  </div>
                ) : (
                  <div className="flex flex-col gap-2">
                    {detail.k8s_references.map((ref) => (
                      <div
                        key={`${ref.cluster_id}-${ref.namespace}-${ref.kind}-${ref.name}`}
                        className="flex items-center justify-between rounded-lg border border-divider-regular bg-background-section px-3 py-2 text-xs"
                      >
                        <div>
                          <div className="font-medium text-text-primary">
                            {ref.cluster_name} · {ref.namespace} / {ref.kind} {ref.name}
                          </div>
                          <div className="text-text-tertiary">副本就绪：{ref.ready}</div>
                        </div>
                        <Button
                          size="small"
                          variant="ghost"
                          onClick={() =>
                            navigate(
                              `/k8s/clusters/${ref.cluster_id}/namespaces/${encodeURIComponent(
                                ref.namespace,
                              )}/workloads/${encodeURIComponent(ref.kind)}/${encodeURIComponent(ref.name)}`,
                            )
                          }
                        >
                          跳转工作负载
                        </Button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
              {detail.locked_by_k8s ? (
                <div className="mt-3 text-xs text-text-tertiary">
                  由于存在运行中的 K8s 工作负载引用，此镜像已自动开启防误删保护。
                </div>
              ) : null}
            </Card>
          </div>

          <Card className="overflow-hidden">
            <div className="border-b border-divider-regular px-4 pt-2">
              <Tabs
                value={activeTab}
                onChange={setActiveTab}
                items={[
                  { value: 'layers', label: `镜像层 Layers 体积分析 (${detail.layers.length})` },
                  {
                    value: 'scan',
                    label: detail.scan_summary
                      ? `安全漏洞扫描 (${detail.scan_summary.high} 高危 / ${detail.scan_summary.medium} 中危)`
                      : '安全漏洞扫描 (企业版)',
                  },
                  { value: 'manifest', label: 'Manifest & Labels (JSON)' },
                ]}
              />
            </div>

            <div className="p-4">
              {activeTab === 'layers' ? (
                <div className="overflow-x-auto">
                  <table className="w-full border-collapse text-left text-xs">
                    <thead>
                      <tr className="border-b border-divider-regular bg-background-section text-text-tertiary">
                        <th className="w-14 px-3 py-2 font-medium">序号</th>
                        <th className="px-3 py-2 font-medium">Dockerfile 指令</th>
                        <th className="w-48 px-3 py-2 font-medium">体积占比</th>
                        <th className="w-28 px-3 py-2 text-right font-medium">层大小</th>
                      </tr>
                    </thead>
                    <tbody>
                      {detail.layers.map((layer) => (
                        <tr key={layer.index} className="border-b border-divider-subtle">
                          <td className="px-3 py-2.5 tabular-nums text-text-tertiary">#{layer.index}</td>
                          <td className="max-w-xl px-3 py-2.5">
                            <code className="break-all font-mono text-xs text-text-primary">
                              {layer.instruction}
                            </code>
                          </td>
                          <td className="px-3 py-2.5">
                            <div className="flex items-center gap-2">
                              <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-background-default-burn">
                                <div
                                  className="h-full rounded-full bg-state-accent-solid"
                                  style={{ width: `${Math.min(100, layer.ratio_percent)}%` }}
                                />
                              </div>
                              <span className="w-10 text-right tabular-nums text-text-tertiary">
                                {layer.ratio_percent}%
                              </span>
                            </div>
                          </td>
                          <td className="px-3 py-2.5 text-right tabular-nums text-text-primary">
                            {formatBytes(layer.size_bytes)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : null}

              {activeTab === 'scan' ? (
                detail.scan_summary ? (
                  <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                    <Card className="p-4">
                      <div className="text-xs text-text-tertiary">高危漏洞</div>
                      <div className="mt-2 text-2xl font-semibold tabular-nums text-text-destructive">
                        {detail.scan_summary.high}
                      </div>
                    </Card>
                    <Card className="p-4">
                      <div className="text-xs text-text-tertiary">中危漏洞</div>
                      <div className="mt-2 text-2xl font-semibold tabular-nums text-text-warning">
                        {detail.scan_summary.medium}
                      </div>
                    </Card>
                    <Card className="p-4">
                      <div className="text-xs text-text-tertiary">低危漏洞</div>
                      <div className="mt-2 text-2xl font-semibold tabular-nums text-text-primary">
                        {detail.scan_summary.low}
                      </div>
                    </Card>
                    <Card className="p-4">
                      <div className="text-xs text-text-tertiary">未知 / 合计</div>
                      <div className="mt-2 text-2xl font-semibold tabular-nums text-text-secondary">
                        {detail.scan_summary.total}
                      </div>
                    </Card>
                  </div>
                ) : (
                  <EmptyState
                    icon="icon-[ri--shield-check-line]"
                    title="未获取到安全扫描结果"
                    description="安全漏洞扫描汇总仅在阿里云 ACR 企业版（EE）开启安全扫描后返回。"
                  />
                )
              ) : null}

              {activeTab === 'manifest' ? (
                <CodeEditor
                  value={JSON.stringify({ labels: detail.labels, manifest: detail.manifest }, null, 2)}
                  onChange={() => undefined}
                  language="json"
                  readOnly
                  minHeight={360}
                />
              ) : null}
            </div>
          </Card>
        </div>
      </PageBody>

      <Dialog
        open={retagOpen}
        onOpenChange={setRetagOpen}
        title={`零下载 Retag 晋升 · ${repository}:${tag}`}
        description="通过 OCI Registry Manifest API 服务端直接打新 Tag，无需下载镜像。"
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setRetagOpen(false)}>
              取消
            </Button>
            <Button
              loading={retagMutation.isPending}
              disabled={!targetTag.trim()}
              onClick={() => retagMutation.mutate()}
            >
              确认晋升
            </Button>
          </div>
        }
      >
        <Field label="目标新 Tag 名称" required>
          <Input
            value={targetTag}
            onChange={(event) => setTargetTag(event.target.value)}
            placeholder="例如：release-v2.15.0 或 latest"
          />
        </Field>
      </Dialog>
    </div>
  )
}
