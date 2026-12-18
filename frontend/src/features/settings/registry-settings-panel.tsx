import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Badge,
  Button,
  Card,
  Dialog,
  Drawer,
  EmptyState,
  Field,
  Input,
  Loading,
  SegmentedControl,
  Select,
  StatusDot,
  Switch,
  Textarea,
  errorMessage,
  toast,
  useProjects,
  type PluginGeneralSettingsSectionProps,
} from '@tasknexus/plugin-sdk'
import {
  providerDisplayLabel,
  registryApi,
  registryKeys,
  type RegistryInstanceItem,
  type RegistryInstancePayload,
  type RegistryProvider,
} from '@/service/registry-api'

type InstanceFormState = {
  name: string
  slug: string
  provider: RegistryProvider
  region_id: string
  instance_id: string
  endpoint: string
  vpc_endpoint: string
  default_namespace: string
  access_key_id: string
  access_key_secret: string
  registry_username: string
  registry_password: string
  verify_ssl: boolean
  is_default: boolean
}

function createInitialForm(instance?: RegistryInstanceItem): InstanceFormState {
  if (!instance) {
    return {
      name: '',
      slug: '',
      provider: 'aliyun_acr_personal',
      region_id: 'cn-hangzhou',
      instance_id: '',
      endpoint: 'registry.cn-hangzhou.aliyuncs.com',
      vpc_endpoint: 'registry-vpc.cn-hangzhou.aliyuncs.com',
      default_namespace: '',
      access_key_id: '',
      access_key_secret: '',
      registry_username: '',
      registry_password: '',
      verify_ssl: true,
      is_default: false,
    }
  }
  return {
    name: instance.name,
    slug: instance.slug,
    provider: instance.provider,
    region_id: instance.region_id,
    instance_id: instance.instance_id,
    endpoint: instance.endpoint,
    vpc_endpoint: instance.vpc_endpoint,
    default_namespace: instance.default_namespace,
    access_key_id: '',
    access_key_secret: '',
    registry_username: instance.registry_username,
    registry_password: '',
    verify_ssl: instance.verify_ssl,
    is_default: instance.is_default,
  }
}

export function RegistrySettingsPanel(_props: PluginGeneralSettingsSectionProps) {
  const queryClient = useQueryClient()
  const projectsQuery = useProjects()
  const projects = projectsQuery.data ?? []

  const [drawerOpen, setDrawerOpen] = useState(false)
  const [editingInstance, setEditingInstance] = useState<RegistryInstanceItem | null>(null)
  const [formState, setFormState] = useState<InstanceFormState>(() => createInitialForm())

  const [bindingDialogOpen, setBindingDialogOpen] = useState(false)
  const [bindingProjectId, setBindingProjectId] = useState('')
  const [bindingInstanceId, setBindingInstanceId] = useState('')
  const [bindingNamespaces, setBindingNamespaces] = useState('')
  const [bindingDefaultNamespace, setBindingDefaultNamespace] = useState('')

  const instancesQuery = useQuery({
    queryKey: registryKeys.instances(),
    queryFn: () => registryApi.listInstances(),
  })

  const bindingsQuery = useQuery({
    queryKey: registryKeys.bindings(),
    queryFn: () => registryApi.listBindings(),
  })

  const refreshAll = () => {
    void queryClient.invalidateQueries({ queryKey: registryKeys.all })
  }

  const saveInstanceMutation = useMutation({
    mutationFn: () => {
      const payload: RegistryInstancePayload = {
        name: formState.name.trim(),
        slug: formState.slug.trim(),
        provider: formState.provider,
        region_id: formState.region_id.trim(),
        instance_id: formState.instance_id.trim(),
        endpoint: formState.endpoint.trim(),
        vpc_endpoint: formState.vpc_endpoint.trim(),
        default_namespace: formState.default_namespace.trim(),
        registry_username: formState.registry_username.trim(),
        verify_ssl: formState.verify_ssl,
        is_default: formState.is_default,
      }
      if (formState.access_key_id.trim()) {
        payload.access_key_id = formState.access_key_id.trim()
      }
      if (formState.access_key_secret.trim()) {
        payload.access_key_secret = formState.access_key_secret.trim()
      }
      if (formState.registry_password.trim()) {
        payload.registry_password = formState.registry_password.trim()
      }
      if (editingInstance) {
        return registryApi.updateInstance(editingInstance.id, payload)
      }
      return registryApi.createInstance(payload)
    },
    onSuccess: () => {
      toast.success(editingInstance ? '镜像源配置已更新。' : '容器镜像源已接入。')
      setDrawerOpen(false)
      refreshAll()
    },
    onError: (error) => toast.error(errorMessage(error, '保存镜像源失败。')),
  })

  const testInstanceMutation = useMutation({
    mutationFn: (instanceId: number) => registryApi.testInstance(instanceId),
    onSuccess: (result) => {
      toast.success(`${result.message}（${result.latency_ms}ms）`)
      refreshAll()
    },
    onError: (error) => toast.error(errorMessage(error, '镜像源连通性检测失败。')),
  })

  const deleteInstanceMutation = useMutation({
    mutationFn: (instanceId: number) => registryApi.deleteInstance(instanceId),
    onSuccess: () => {
      toast.success('已移除镜像源实例。')
      refreshAll()
    },
    onError: (error) => toast.error(errorMessage(error, '移除镜像源失败。')),
  })

  const createBindingMutation = useMutation({
    mutationFn: () => {
      const namespaces = bindingNamespaces
        .split(/[\n,]+/)
        .map((item) => item.trim())
        .filter(Boolean)
      return registryApi.createBinding({
        project: Number(bindingProjectId),
        instance: Number(bindingInstanceId),
        allowed_namespaces: namespaces,
        default_namespace: bindingDefaultNamespace.trim() || namespaces[0] || '',
      })
    },
    onSuccess: () => {
      toast.success('项目镜像命名空间授权已添加。')
      setBindingDialogOpen(false)
      refreshAll()
    },
    onError: (error) => toast.error(errorMessage(error, '添加授权失败。')),
  })

  const deleteBindingMutation = useMutation({
    mutationFn: (bindingId: number) => registryApi.deleteBinding(bindingId),
    onSuccess: () => {
      toast.success('已撤销项目授权。')
      refreshAll()
    },
    onError: (error) => toast.error(errorMessage(error, '撤销授权失败。')),
  })

  const instances = instancesQuery.data ?? []
  const bindings = bindingsQuery.data ?? []

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold text-text-primary">已接入镜像源实例 ({instances.length})</h3>
          <p className="mt-0.5 text-xs text-text-tertiary">
            支持阿里云 ACR 个人版、企业版（EE）与标准 OCI Registry V2，凭据全部由平台密钥加密托管。
          </p>
        </div>
        <Button
          size="small"
          onClick={() => {
            setEditingInstance(null)
            setFormState(createInitialForm())
            setDrawerOpen(true)
          }}
        >
          <span className="icon-[ri--add-line] mr-1 h-4 w-4" />
          接入镜像源
        </Button>
      </div>

      {instancesQuery.isLoading ? (
        <Loading label="正在加载镜像源实例..." />
      ) : instances.length === 0 ? (
        <EmptyState
          icon="icon-[ri--box-3-line]"
          title="尚未接入任何容器镜像源"
          description="点击右上角「接入镜像源」，支持阿里云 ACR 个人版、企业版与标准 OCI 仓库。"
        />
      ) : (
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
          {instances.map((instance) => (
            <Card key={instance.id} className="flex flex-col justify-between gap-3 p-4">
              <div className="flex flex-col gap-2">
                <div className="flex items-start justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-semibold text-text-primary">{instance.name}</span>
                    <Badge
                      tone={
                        instance.provider === 'aliyun_acr_enterprise'
                          ? 'blue'
                          : instance.provider === 'aliyun_acr_personal'
                            ? 'orange'
                            : 'gray'
                      }
                      size="small"
                    >
                      {providerDisplayLabel(instance.provider)}
                    </Badge>
                    {instance.is_default ? (
                      <Badge tone="blue" size="small">
                        默认源
                      </Badge>
                    ) : null}
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Button
                      size="small"
                      variant="secondary"
                      loading={testInstanceMutation.isPending}
                      onClick={() => testInstanceMutation.mutate(instance.id)}
                    >
                      测试连通
                    </Button>
                    <Button
                      size="small"
                      variant="ghost"
                      onClick={() => {
                        setEditingInstance(instance)
                        setFormState(createInitialForm(instance))
                        setDrawerOpen(true)
                      }}
                    >
                      编辑
                    </Button>
                    <Button
                      size="small"
                      variant="ghost"
                      tone="destructive"
                      onClick={() => deleteInstanceMutation.mutate(instance.id)}
                    >
                      删除
                    </Button>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 text-xs text-text-secondary">
                  <StatusDot tone={instance.last_checked_at ? 'success' : 'disabled'} />
                  <span>{instance.last_status_message || '尚未探测'}</span>
                  {instance.last_latency_ms !== null ? <span>· {instance.last_latency_ms}ms</span> : null}
                </div>

                <div className="text-xs text-text-tertiary">
                  Endpoint: {instance.endpoint}
                  {instance.vpc_endpoint ? ` · VPC: ${instance.vpc_endpoint}` : ''}
                </div>
                {instance.instance_id ? (
                  <div className="text-xs text-text-tertiary">
                    Instance ID: {instance.instance_id} · {instance.region_id}
                  </div>
                ) : null}

                <div className="flex flex-wrap gap-1.5 pt-1">
                  {instance.has_access_key ? (
                    <Badge tone="green" size="small">
                      RAM AK/SK 加密托管 · 支持 1h 临时 Token
                    </Badge>
                  ) : null}
                  {instance.has_registry_password ? (
                    <Badge tone="gray" size="small">
                      Registry 账密已配置
                    </Badge>
                  ) : null}
                  <Badge tone="gray" size="small">
                    已授权 {instance.project_binding_count} 个项目
                  </Badge>
                </div>
              </div>
            </Card>
          ))}
        </div>
      )}

      <Card className="overflow-hidden">
        <div className="flex items-center justify-between border-b border-divider-regular px-4 py-3">
          <div>
            <h3 className="text-sm font-semibold text-text-primary">项目命名空间授权矩阵</h3>
            <p className="mt-0.5 text-xs text-text-tertiary">
              控制各项目可见与可操作的镜像命名空间（支持精确名与 * 通配前缀）。
            </p>
          </div>
          <Button
            size="small"
            variant="secondary"
            disabled={instances.length === 0 || projects.length === 0}
            onClick={() => {
              setBindingProjectId(String(projects[0]?.id ?? ''))
              setBindingInstanceId(String(instances[0]?.id ?? ''))
              setBindingNamespaces(instances[0]?.default_namespace || '')
              setBindingDefaultNamespace(instances[0]?.default_namespace || '')
              setBindingDialogOpen(true)
            }}
          >
            + 添加项目授权
          </Button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-divider-regular bg-background-section text-text-tertiary">
                <th className="px-4 py-2.5 font-medium">所属项目</th>
                <th className="px-4 py-2.5 font-medium">授权镜像源</th>
                <th className="px-4 py-2.5 font-medium">允许的命名空间</th>
                <th className="px-4 py-2.5 font-medium">默认命名空间</th>
                <th className="px-4 py-2.5 text-right font-medium">操作</th>
              </tr>
            </thead>
            <tbody>
              {bindings.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-text-tertiary">
                    尚未配置项目命名空间授权。
                  </td>
                </tr>
              ) : (
                bindings.map((binding) => (
                  <tr key={binding.id} className="border-b border-divider-subtle">
                    <td className="px-4 py-3 font-medium text-text-primary">{binding.project_name}</td>
                    <td className="px-4 py-3 text-text-primary">{binding.instance_name}</td>
                    <td className="px-4 py-3">
                      <div className="flex flex-wrap gap-1">
                        {binding.allowed_namespaces.map((pattern) => (
                          <Badge key={pattern} tone="gray" size="small">
                            {pattern}
                          </Badge>
                        ))}
                      </div>
                    </td>
                    <td className="px-4 py-3 text-text-secondary">{binding.default_namespace || '-'}</td>
                    <td className="px-4 py-3 text-right">
                      <Button
                        size="small"
                        variant="ghost"
                        tone="destructive"
                        onClick={() => deleteBindingMutation.mutate(binding.id)}
                      >
                        撤销
                      </Button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </Card>

      <Drawer
        open={drawerOpen}
        onOpenChange={setDrawerOpen}
        title={editingInstance ? `编辑镜像源 · ${editingInstance.name}` : '接入容器镜像源'}
        description="支持阿里云 ACR 个人版、企业版（EE）与标准 OCI Registry，凭据加密存储永不回传明文。"
        width={520}
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setDrawerOpen(false)}>
              取消
            </Button>
            <Button loading={saveInstanceMutation.isPending} onClick={() => saveInstanceMutation.mutate()}>
              保存镜像源
            </Button>
          </div>
        }
      >
        <div className="flex flex-col gap-4">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field label="实例名称" required>
              <Input
                value={formState.name}
                onChange={(event) => setFormState((current) => ({ ...current, name: event.target.value }))}
                placeholder="例如：阿里云杭州个人版"
              />
            </Field>
            <Field label="唯一标识（slug）" required>
              <Input
                value={formState.slug}
                onChange={(event) => setFormState((current) => ({ ...current, slug: event.target.value }))}
                placeholder="例如：aliyun-cn-hangzhou"
              />
            </Field>
          </div>

          <Field label="镜像源类型（Provider）">
            <SegmentedControl
              value={formState.provider}
              onChange={(value) => setFormState((current) => ({ ...current, provider: value }))}
              options={[
                { value: 'aliyun_acr_personal', label: '阿里云个人版' },
                { value: 'aliyun_acr_enterprise', label: '阿里云企业版 EE' },
                { value: 'oci_v2', label: '标准 OCI V2' },
              ]}
            />
          </Field>

          {formState.provider !== 'oci_v2' ? (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Field label="阿里云地域（Region ID）">
                <Input
                  value={formState.region_id}
                  onChange={(event) => setFormState((current) => ({ ...current, region_id: event.target.value }))}
                  placeholder="cn-hangzhou"
                />
              </Field>
              {formState.provider === 'aliyun_acr_enterprise' ? (
                <Field label="企业版实例 ID（InstanceId）" required>
                  <Input
                    value={formState.instance_id}
                    onChange={(event) => setFormState((current) => ({ ...current, instance_id: event.target.value }))}
                    placeholder="cri-xxxxxxxx"
                  />
                </Field>
              ) : null}
            </div>
          ) : null}

          <Field label="公网 Endpoint 域名" required>
            <Input
              value={formState.endpoint}
              onChange={(event) => setFormState((current) => ({ ...current, endpoint: event.target.value }))}
              placeholder="registry.cn-hangzhou.aliyuncs.com"
            />
          </Field>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field label="VPC 内网 Endpoint（可选）">
              <Input
                value={formState.vpc_endpoint}
                onChange={(event) => setFormState((current) => ({ ...current, vpc_endpoint: event.target.value }))}
                placeholder="registry-vpc.cn-hangzhou.aliyuncs.com"
              />
            </Field>
            <Field label="默认命名空间">
              <Input
                value={formState.default_namespace}
                onChange={(event) =>
                  setFormState((current) => ({ ...current, default_namespace: event.target.value }))
                }
                placeholder="例如：gem_private"
              />
            </Field>
          </div>

          {formState.provider !== 'oci_v2' ? (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Field label="RAM AccessKey ID">
                <Input
                  value={formState.access_key_id}
                  onChange={(event) => setFormState((current) => ({ ...current, access_key_id: event.target.value }))}
                  placeholder={editingInstance?.has_access_key ? '已加密存储，留空不变' : 'LTAI...'}
                />
              </Field>
              <Field label="RAM AccessKey Secret">
                <Input
                  type="password"
                  value={formState.access_key_secret}
                  onChange={(event) =>
                    setFormState((current) => ({ ...current, access_key_secret: event.target.value }))
                  }
                  placeholder={editingInstance?.has_access_key ? '已加密存储，留空不变' : '输入 Secret'}
                />
              </Field>
            </div>
          ) : null}

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field label="Registry 用户名（可选 / OCI V2 必填）">
              <Input
                value={formState.registry_username}
                onChange={(event) =>
                  setFormState((current) => ({ ...current, registry_username: event.target.value }))
                }
              />
            </Field>
            <Field label="Registry 密码 / Token（可选）">
              <Input
                type="password"
                value={formState.registry_password}
                onChange={(event) =>
                  setFormState((current) => ({ ...current, registry_password: event.target.value }))
                }
                placeholder={editingInstance?.has_registry_password ? '已加密存储，留空不变' : '输入访问密码'}
              />
            </Field>
          </div>

          <div className="flex flex-col gap-2.5 rounded-lg border border-divider-regular bg-background-section p-3">
            <Switch
              checked={formState.verify_ssl}
              onChange={(checked) => setFormState((current) => ({ ...current, verify_ssl: checked }))}
              label="校验 HTTPS TLS 证书"
            />
            <Switch
              checked={formState.is_default}
              onChange={(checked) => setFormState((current) => ({ ...current, is_default: checked }))}
              label="设为平台默认镜像源"
            />
          </div>
        </div>
      </Drawer>

      <Dialog
        open={bindingDialogOpen}
        onOpenChange={setBindingDialogOpen}
        title="添加项目镜像命名空间授权"
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setBindingDialogOpen(false)}>
              取消
            </Button>
            <Button loading={createBindingMutation.isPending} onClick={() => createBindingMutation.mutate()}>
              确认授权
            </Button>
          </div>
        }
      >
        <div className="flex flex-col gap-3">
          <Field label="目标项目" required>
            <Select
              value={bindingProjectId}
              onChange={(value) => setBindingProjectId(String(value))}
              options={projects.map((project) => ({ value: String(project.id), label: project.name }))}
            />
          </Field>
          <Field label="镜像源实例" required>
            <Select
              value={bindingInstanceId}
              onChange={(value) => setBindingInstanceId(String(value))}
              options={instances.map((item) => ({ value: String(item.id), label: item.name }))}
            />
          </Field>
          <Field label="允许的命名空间（逗号或换行分隔，支持 * 通配）" required>
            <Textarea
              rows={3}
              value={bindingNamespaces}
              onChange={(event) => setBindingNamespaces(event.target.value)}
              placeholder="例如：gem_private, game-*"
            />
          </Field>
          <Field label="默认命名空间">
            <Input
              value={bindingDefaultNamespace}
              onChange={(event) => setBindingDefaultNamespace(event.target.value)}
            />
          </Field>
        </div>
      </Dialog>
    </div>
  )
}
