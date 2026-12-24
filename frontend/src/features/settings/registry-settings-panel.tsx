import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Badge,
  Button,
  Dialog,
  Drawer,
  EmptyState,
  Field,
  Input,
  Panel,
  ResourceToolbar,
  SecretField,
  SegmentedControl,
  Select,
  SettingSwitch,
  SettingsQueryGuard,
  SettingsSection,
  StatusDot,
  Tabs,
  Textarea,
  confirm,
  errorMessage,
  toast,
  useProjects,
  type PluginGeneralSettingsSectionProps,
  type StatusDotTone,
} from '@tasknexus/plugin-sdk'
import {
  registryApi,
  registryKeys,
  type RegistryInstanceItem,
  type RegistryInstancePayload,
  type RegistryProvider,
} from '@/service/registry-api'

type SettingsTab = 'instances' | 'bindings'
type ProviderFilter = 'all' | RegistryProvider

const FAILURE_MESSAGE_PATTERN = /失败|错误|异常|拒绝|超时|error|fail|denied|unauthorized|forbidden|timeout|refused/i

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

function parseNamespaceText(raw: string): string[] {
  return raw
    .split(/[\n,]+/)
    .map((item) => item.trim())
    .filter(Boolean)
}

function resolveInstanceStatusTone(instance: RegistryInstanceItem, testError?: string): StatusDotTone {
  if (!instance.enabled) {
    return 'disabled'
  }
  if (testError) {
    return 'error'
  }
  if (!instance.last_checked_at) {
    return 'disabled'
  }
  if (FAILURE_MESSAGE_PATTERN.test(instance.last_status_message)) {
    return 'error'
  }
  return 'success'
}

export function RegistrySettingsPanel(_props: PluginGeneralSettingsSectionProps) {
  const { t } = useTranslation('containerRegistrySettings')
  const queryClient = useQueryClient()
  const projectsQuery = useProjects()
  const projects = projectsQuery.data ?? []

  const [activeTab, setActiveTab] = useState<SettingsTab>('instances')
  const [instanceSearch, setInstanceSearch] = useState('')
  const [providerFilter, setProviderFilter] = useState<ProviderFilter>('all')
  const [bindingSearch, setBindingSearch] = useState('')

  const [testingInstanceId, setTestingInstanceId] = useState<number | null>(null)
  const [instanceTestErrors, setInstanceTestErrors] = useState<Record<number, string>>({})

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

  const refetchAll = () => {
    void Promise.all([instancesQuery.refetch(), bindingsQuery.refetch()])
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
      if (editingInstance) {
        setInstanceTestErrors((current) => {
          const next = { ...current }
          delete next[editingInstance.id]
          return next
        })
      }
      toast.success(editingInstance ? t('instances.updatedSuccess') : t('instances.createdSuccess'))
      setDrawerOpen(false)
      refreshAll()
    },
    onError: (error) => toast.error(errorMessage(error, t('instances.saveFailed'))),
  })

  const testInstanceMutation = useMutation({
    mutationFn: (instanceId: number) => registryApi.testInstance(instanceId),
    onMutate: (instanceId) => {
      setTestingInstanceId(instanceId)
    },
    onSuccess: (result, instanceId) => {
      setInstanceTestErrors((current) => {
        const next = { ...current }
        delete next[instanceId]
        return next
      })
      toast.success(
        t('instances.testSuccess', {
          message: result.message,
          latency: result.latency_ms,
        }),
      )
      refreshAll()
    },
    onError: (error, instanceId) => {
      const message = errorMessage(error, t('instances.testFailed'))
      setInstanceTestErrors((current) => ({ ...current, [instanceId]: message }))
      toast.error(message)
    },
    onSettled: () => {
      setTestingInstanceId(null)
    },
  })

  const deleteInstanceMutation = useMutation({
    mutationFn: (instanceId: number) => registryApi.deleteInstance(instanceId),
    onSuccess: () => {
      toast.success(t('instances.deletedSuccess'))
      refreshAll()
    },
    onError: (error) => toast.error(errorMessage(error, t('instances.deleteFailed'))),
  })

  const handleDeleteInstance = async (instance: RegistryInstanceItem) => {
    const confirmed = await confirm({
      title: t('instances.deleteConfirmTitle'),
      description: t('instances.deleteConfirmDescription', { name: instance.name }),
      confirmText: t('common.delete'),
      cancelText: t('common.cancel'),
      destructive: true,
    })
    if (confirmed) {
      deleteInstanceMutation.mutate(instance.id)
    }
  }

  const createBindingMutation = useMutation({
    mutationFn: () => {
      const namespaces = parseNamespaceText(bindingNamespaces)
      return registryApi.createBinding({
        project: Number(bindingProjectId),
        instance: Number(bindingInstanceId),
        allowed_namespaces: namespaces,
        default_namespace: bindingDefaultNamespace.trim() || namespaces[0] || '',
      })
    },
    onSuccess: () => {
      toast.success(t('bindings.createdSuccess'))
      setBindingDialogOpen(false)
      refreshAll()
    },
    onError: (error) => toast.error(errorMessage(error, t('bindings.createFailed'))),
  })

  const deleteBindingMutation = useMutation({
    mutationFn: (bindingId: number) => registryApi.deleteBinding(bindingId),
    onSuccess: () => {
      toast.success(t('bindings.deletedSuccess'))
      refreshAll()
    },
    onError: (error) => toast.error(errorMessage(error, t('bindings.deleteFailed'))),
  })

  const handleRevokeBinding = async (bindingId: number, projectName: string, instanceName: string) => {
    const confirmed = await confirm({
      title: t('bindings.revokeConfirmTitle'),
      description: t('bindings.revokeConfirmDescription', {
        project: projectName,
        instance: instanceName,
      }),
      confirmText: t('common.revoke'),
      cancelText: t('common.cancel'),
      destructive: true,
    })
    if (confirmed) {
      deleteBindingMutation.mutate(bindingId)
    }
  }

  const handleOpenCreateInstance = () => {
    setEditingInstance(null)
    setFormState(createInitialForm())
    setDrawerOpen(true)
  }

  const handleOpenEditInstance = (instance: RegistryInstanceItem) => {
    setEditingInstance(instance)
    setFormState(createInitialForm(instance))
    setDrawerOpen(true)
  }

  const instances = instancesQuery.data ?? []
  const bindings = bindingsQuery.data ?? []

  const handleOpenCreateBinding = () => {
    setBindingProjectId(String(projects[0]?.id ?? ''))
    setBindingInstanceId(String(instances[0]?.id ?? ''))
    setBindingNamespaces(instances[0]?.default_namespace || '')
    setBindingDefaultNamespace(instances[0]?.default_namespace || '')
    setBindingDialogOpen(true)
  }

  const filteredInstances = useMemo(() => {
    const keyword = instanceSearch.trim().toLowerCase()
    return instances.filter((instance) => {
      if (providerFilter !== 'all' && instance.provider !== providerFilter) {
        return false
      }
      if (!keyword) {
        return true
      }
      return (
        instance.name.toLowerCase().includes(keyword) ||
        instance.slug.toLowerCase().includes(keyword) ||
        instance.endpoint.toLowerCase().includes(keyword) ||
        instance.vpc_endpoint.toLowerCase().includes(keyword)
      )
    })
  }, [instances, instanceSearch, providerFilter])

  const filteredBindings = useMemo(() => {
    const keyword = bindingSearch.trim().toLowerCase()
    if (!keyword) {
      return bindings
    }
    return bindings.filter(
      (binding) =>
        binding.project_name.toLowerCase().includes(keyword) ||
        binding.instance_name.toLowerCase().includes(keyword) ||
        binding.instance_slug.toLowerCase().includes(keyword) ||
        binding.default_namespace.toLowerCase().includes(keyword) ||
        binding.allowed_namespaces.some((pattern) => pattern.toLowerCase().includes(keyword)),
    )
  }, [bindings, bindingSearch])

  const isInstanceFormValid =
    Boolean(formState.name.trim()) &&
    Boolean(formState.slug.trim()) &&
    Boolean(formState.endpoint.trim()) &&
    (formState.provider !== 'aliyun_acr_enterprise' || Boolean(formState.instance_id.trim())) &&
    (formState.provider !== 'oci_v2' || Boolean(formState.registry_username.trim()))

  const isBindingFormValid =
    Boolean(bindingProjectId) &&
    Boolean(bindingInstanceId) &&
    parseNamespaceText(bindingNamespaces).length > 0

  const isLoading = instancesQuery.isLoading || bindingsQuery.isLoading
  const isError = instancesQuery.isError || bindingsQuery.isError
  const queryError = instancesQuery.error ?? bindingsQuery.error

  return (
    <SettingsQueryGuard
      isLoading={isLoading}
      isError={isError}
      error={queryError}
      errorTitle={t('common.loadFailed')}
      onRetry={refetchAll}
    >
      <div className="flex flex-col gap-5">
        <Tabs
          value={activeTab}
          onChange={setActiveTab}
          items={[
            {
              value: 'instances',
              label: t('tabs.instances'),
              icon: 'icon-[ri--box-3-line]',
              badge: (
                <Badge tone="gray" size="small" className="tabular-nums">
                  {instances.length}
                </Badge>
              ),
            },
            {
              value: 'bindings',
              label: t('tabs.bindings'),
              icon: 'icon-[ri--shield-keyhole-line]',
              badge: (
                <Badge tone="gray" size="small" className="tabular-nums">
                  {bindings.length}
                </Badge>
              ),
            },
          ]}
        />

        {activeTab === 'instances' ? (
          <div className="flex flex-col gap-4">
            <ResourceToolbar
              search={instanceSearch}
              onSearchChange={setInstanceSearch}
              searchPlaceholder={t('instances.searchPlaceholder')}
              filters={
                <SegmentedControl
                  size="small"
                  value={providerFilter}
                  onChange={setProviderFilter}
                  options={[
                    { value: 'all', label: t('common.all') },
                    { value: 'aliyun_acr_personal', label: t('providers.shortPersonal') },
                    { value: 'aliyun_acr_enterprise', label: t('providers.shortEnterprise') },
                    { value: 'oci_v2', label: t('providers.shortOci') },
                  ]}
                />
              }
              summary={t('instances.summary', { count: filteredInstances.length, total: instances.length })}
              actions={
                <Button size="small" variant="primary" onClick={handleOpenCreateInstance}>
                  <span className="icon-[ri--add-line] size-4" />
                  {t('instances.connectAction')}
                </Button>
              }
            />

            {instances.length === 0 ? (
              <EmptyState
                icon="icon-[ri--box-3-line]"
                title={t('instances.emptyTitle')}
                description={t('instances.emptyDescription')}
                action={
                  <Button size="small" variant="primary" onClick={handleOpenCreateInstance}>
                    <span className="icon-[ri--add-line] size-4" />
                    {t('instances.connectAction')}
                  </Button>
                }
              />
            ) : filteredInstances.length === 0 ? (
              <EmptyState
                icon="icon-[ri--search-line]"
                title={t('instances.filteredEmptyTitle')}
                description={t('instances.filteredEmptyDescription')}
                action={
                  <Button
                    size="small"
                    variant="secondary"
                    onClick={() => {
                      setInstanceSearch('')
                      setProviderFilter('all')
                    }}
                  >
                    {t('common.resetFilter')}
                  </Button>
                }
              />
            ) : (
              <div className="grid grid-cols-1 gap-3.5 md:grid-cols-2 2xl:grid-cols-3">
                {filteredInstances.map((instance) => {
                  const testError = instanceTestErrors[instance.id]
                  const statusTone = resolveInstanceStatusTone(instance, testError)
                  return (
                    <Panel key={instance.id} className="flex flex-col justify-between gap-3 p-4">
                      <div className="flex flex-col gap-2">
                        <div className="flex items-start justify-between gap-2">
                          <div className="flex min-w-0 flex-col gap-0.5">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="text-text-primary system-sm-semibold">{instance.name}</span>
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
                                {t(`providers.${instance.provider}`)}
                              </Badge>
                              {instance.is_default ? (
                                <Badge tone="blue" size="small">
                                  {t('instances.defaultBadge')}
                                </Badge>
                              ) : null}
                              {!instance.enabled ? (
                                <Badge tone="red" size="small">
                                  {t('instances.disabledBadge')}
                                </Badge>
                              ) : null}
                            </div>
                            <span className="text-text-tertiary system-xs-regular">{instance.slug}</span>
                          </div>

                          <div className="flex shrink-0 items-center gap-1">
                            <Button
                              size="small"
                              variant="secondary"
                              loading={testingInstanceId === instance.id}
                              onClick={() => testInstanceMutation.mutate(instance.id)}
                            >
                              {t('instances.testAction')}
                            </Button>
                            <Button
                              size="small"
                              variant="ghost"
                              onClick={() => handleOpenEditInstance(instance)}
                            >
                              {t('common.edit')}
                            </Button>
                            <Button
                              size="small"
                              variant="ghost"
                              tone="destructive"
                              onClick={() => void handleDeleteInstance(instance)}
                            >
                              {t('common.delete')}
                            </Button>
                          </div>
                        </div>

                        <div className="flex flex-wrap items-center gap-2 text-text-secondary system-xs-regular">
                          <StatusDot tone={statusTone} />
                          {!instance.enabled ? (
                            <span className="text-text-tertiary">{t('instances.disabledStatus')}</span>
                          ) : testError ? (
                            <span className="text-text-destructive">{testError}</span>
                          ) : (
                            <>
                              <span className={statusTone === 'error' ? 'text-text-destructive' : undefined}>
                                {instance.last_status_message || t('instances.notProbed')}
                              </span>
                              {instance.last_latency_ms !== null ? (
                                <span className="tabular-nums">· {instance.last_latency_ms}ms</span>
                              ) : null}
                            </>
                          )}
                        </div>

                        <div className="truncate text-text-tertiary system-xs-regular">
                          {t('instances.endpointLabel', { endpoint: instance.endpoint })}
                          {instance.vpc_endpoint ? t('instances.vpcSuffix', { vpc: instance.vpc_endpoint }) : ''}
                        </div>
                        {instance.instance_id ? (
                          <div className="text-text-tertiary system-xs-regular">
                            {t('instances.instanceIdLabel', {
                              instanceId: instance.instance_id,
                              region: instance.region_id,
                            })}
                          </div>
                        ) : null}

                        <div className="flex flex-wrap gap-1.5 pt-1">
                          {instance.has_access_key ? (
                            <Badge tone="green" size="small">
                              {t('instances.ramBadge')}
                            </Badge>
                          ) : null}
                          {instance.has_registry_password ? (
                            <Badge tone="gray" size="small">
                              {t('instances.passwordBadge')}
                            </Badge>
                          ) : null}
                          <Badge tone="gray" size="small" className="tabular-nums">
                            {t('instances.bindingCount', { count: instance.project_binding_count })}
                          </Badge>
                        </div>
                      </div>
                    </Panel>
                  )
                })}
              </div>
            )}
          </div>
        ) : null}

        {activeTab === 'bindings' ? (
          <div className="flex flex-col gap-4">
            <ResourceToolbar
              search={bindingSearch}
              onSearchChange={setBindingSearch}
              searchPlaceholder={t('bindings.searchPlaceholder')}
              summary={t('bindings.summary', { count: filteredBindings.length })}
              actions={
                <Button
                  size="small"
                  variant="primary"
                  disabled={instances.length === 0 || projects.length === 0}
                  onClick={handleOpenCreateBinding}
                >
                  <span className="icon-[ri--add-line] size-4" />
                  {t('bindings.addAction')}
                </Button>
              }
            />

            <SettingsSection
              icon="icon-[ri--shield-keyhole-line]"
              iconTone="accent"
              title={t('bindings.sectionTitle')}
              description={t('bindings.sectionDescription')}
              badge={
                <Badge tone="gray" size="small" className="tabular-nums">
                  {filteredBindings.length}
                </Badge>
              }
              noPadding
            >
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left">
                  <thead>
                    <tr className="border-b border-divider-regular bg-background-section text-text-tertiary system-xs-medium">
                      <th className="px-5 py-2.5">{t('bindings.colProject')}</th>
                      <th className="px-4 py-2.5">{t('bindings.colInstance')}</th>
                      <th className="px-4 py-2.5">{t('bindings.colNamespaces')}</th>
                      <th className="px-4 py-2.5">{t('bindings.colDefaultNamespace')}</th>
                      <th className="px-5 py-2.5 text-right">{t('bindings.colActions')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredBindings.length === 0 ? (
                      <tr>
                        <td
                          colSpan={5}
                          className="px-5 py-10 text-center text-text-tertiary system-xs-regular"
                        >
                          {bindings.length === 0 ? t('bindings.emptyText') : t('bindings.filteredEmptyText')}
                        </td>
                      </tr>
                    ) : (
                      filteredBindings.map((binding) => (
                        <tr key={binding.id} className="border-b border-divider-subtle last:border-b-0">
                          <td className="px-5 py-3 text-text-primary system-sm-medium">
                            {binding.project_name}
                          </td>
                          <td className="px-4 py-3 text-text-primary system-xs-medium">
                            {binding.instance_name}
                          </td>
                          <td className="px-4 py-3">
                            <div className="flex flex-wrap gap-1">
                              {binding.allowed_namespaces.map((pattern) => (
                                <Badge key={pattern} tone="gray" size="small">
                                  {pattern}
                                </Badge>
                              ))}
                            </div>
                          </td>
                          <td className="px-4 py-3 text-text-secondary system-xs-regular">
                            {binding.default_namespace || '-'}
                          </td>
                          <td className="px-5 py-3 text-right">
                            <Button
                              size="small"
                              variant="ghost"
                              tone="destructive"
                              onClick={() =>
                                void handleRevokeBinding(binding.id, binding.project_name, binding.instance_name)
                              }
                            >
                              {t('common.revoke')}
                            </Button>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </SettingsSection>
          </div>
        ) : null}

        <Drawer
          open={drawerOpen}
          onOpenChange={setDrawerOpen}
          title={
            editingInstance
              ? t('instanceDrawer.editTitle', { name: editingInstance.name })
              : t('instanceDrawer.createTitle')
          }
          description={t('instanceDrawer.description')}
          width={560}
          footer={
            <div className="flex justify-end gap-2">
              <Button variant="secondary" onClick={() => setDrawerOpen(false)}>
                {t('common.cancel')}
              </Button>
              <Button
                variant="primary"
                disabled={!isInstanceFormValid}
                loading={saveInstanceMutation.isPending}
                onClick={() => saveInstanceMutation.mutate()}
              >
                {t('instanceDrawer.saveAction')}
              </Button>
            </div>
          }
        >
          <div className="flex flex-col gap-4">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Field label={t('instanceDrawer.nameLabel')} required>
                <Input
                  value={formState.name}
                  onChange={(event) => setFormState((current) => ({ ...current, name: event.target.value }))}
                  placeholder={t('instanceDrawer.namePlaceholder')}
                />
              </Field>
              <Field label={t('instanceDrawer.slugLabel')} required>
                <Input
                  value={formState.slug}
                  onChange={(event) => setFormState((current) => ({ ...current, slug: event.target.value }))}
                  placeholder={t('instanceDrawer.slugPlaceholder')}
                />
              </Field>
            </div>

            <Field label={t('instanceDrawer.providerLabel')}>
              <SegmentedControl
                value={formState.provider}
                onChange={(value) => setFormState((current) => ({ ...current, provider: value }))}
                options={[
                  { value: 'aliyun_acr_personal', label: t('instanceDrawer.providerPersonalOption') },
                  { value: 'aliyun_acr_enterprise', label: t('instanceDrawer.providerEnterpriseOption') },
                  { value: 'oci_v2', label: t('instanceDrawer.providerOciOption') },
                ]}
              />
            </Field>

            {formState.provider !== 'oci_v2' ? (
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <Field label={t('instanceDrawer.regionLabel')}>
                  <Input
                    value={formState.region_id}
                    onChange={(event) =>
                      setFormState((current) => ({ ...current, region_id: event.target.value }))
                    }
                    placeholder="cn-hangzhou"
                  />
                </Field>
                {formState.provider === 'aliyun_acr_enterprise' ? (
                  <Field label={t('instanceDrawer.instanceIdLabel')} required>
                    <Input
                      value={formState.instance_id}
                      onChange={(event) =>
                        setFormState((current) => ({ ...current, instance_id: event.target.value }))
                      }
                      placeholder={t('instanceDrawer.instanceIdPlaceholder')}
                    />
                  </Field>
                ) : null}
              </div>
            ) : null}

            <Field label={t('instanceDrawer.endpointLabel')} required>
              <Input
                value={formState.endpoint}
                onChange={(event) => setFormState((current) => ({ ...current, endpoint: event.target.value }))}
                placeholder="registry.cn-hangzhou.aliyuncs.com"
              />
            </Field>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Field label={t('instanceDrawer.vpcEndpointLabel')}>
                <Input
                  value={formState.vpc_endpoint}
                  onChange={(event) =>
                    setFormState((current) => ({ ...current, vpc_endpoint: event.target.value }))
                  }
                  placeholder="registry-vpc.cn-hangzhou.aliyuncs.com"
                />
              </Field>
              <Field label={t('instanceDrawer.defaultNamespaceLabel')}>
                <Input
                  value={formState.default_namespace}
                  onChange={(event) =>
                    setFormState((current) => ({ ...current, default_namespace: event.target.value }))
                  }
                  placeholder={t('instanceDrawer.defaultNamespacePlaceholder')}
                />
              </Field>
            </div>

            {formState.provider !== 'oci_v2' ? (
              <div className="flex flex-col gap-3">
                <Field label={t('instanceDrawer.accessKeyIdLabel')}>
                  <Input
                    value={formState.access_key_id}
                    onChange={(event) =>
                      setFormState((current) => ({ ...current, access_key_id: event.target.value }))
                    }
                    placeholder={
                      editingInstance?.has_access_key
                        ? t('instanceDrawer.accessKeyIdConfiguredPlaceholder')
                        : 'LTAI...'
                    }
                  />
                </Field>
                <SecretField
                  label={t('instanceDrawer.accessKeySecretLabel')}
                  value={formState.access_key_secret}
                  configured={editingInstance?.has_access_key}
                  placeholder={
                    editingInstance?.has_access_key
                      ? t('instanceDrawer.accessKeySecretConfiguredPlaceholder')
                      : t('instanceDrawer.accessKeySecretPlaceholder')
                  }
                  onChange={(value) =>
                    setFormState((current) => ({ ...current, access_key_secret: value }))
                  }
                />
              </div>
            ) : null}

            <div className="flex flex-col gap-3">
              <Field
                label={
                  formState.provider === 'oci_v2'
                    ? t('instanceDrawer.usernameLabel')
                    : t('instanceDrawer.usernameOptionalLabel')
                }
                required={formState.provider === 'oci_v2'}
              >
                <Input
                  value={formState.registry_username}
                  onChange={(event) =>
                    setFormState((current) => ({ ...current, registry_username: event.target.value }))
                  }
                />
              </Field>
              <SecretField
                label={t('instanceDrawer.passwordLabel')}
                value={formState.registry_password}
                configured={editingInstance?.has_registry_password}
                placeholder={
                  editingInstance?.has_registry_password
                    ? t('instanceDrawer.passwordConfiguredPlaceholder')
                    : t('instanceDrawer.passwordPlaceholder')
                }
                onChange={(value) =>
                  setFormState((current) => ({ ...current, registry_password: value }))
                }
              />
            </div>

            <div className="flex flex-col gap-2">
              <SettingSwitch
                compact
                title={t('instanceDrawer.verifySslTitle')}
                checked={formState.verify_ssl}
                onChange={(checked) => setFormState((current) => ({ ...current, verify_ssl: checked }))}
              />
              <SettingSwitch
                compact
                title={t('instanceDrawer.isDefaultTitle')}
                checked={formState.is_default}
                onChange={(checked) => setFormState((current) => ({ ...current, is_default: checked }))}
              />
            </div>
          </div>
        </Drawer>

        <Dialog
          open={bindingDialogOpen}
          onOpenChange={setBindingDialogOpen}
          title={t('bindingDialog.title')}
          footer={
            <div className="flex justify-end gap-2">
              <Button variant="secondary" onClick={() => setBindingDialogOpen(false)}>
                {t('common.cancel')}
              </Button>
              <Button
                variant="primary"
                disabled={!isBindingFormValid}
                loading={createBindingMutation.isPending}
                onClick={() => createBindingMutation.mutate()}
              >
                {t('bindingDialog.confirmAction')}
              </Button>
            </div>
          }
        >
          <div className="flex flex-col gap-3">
            <Field label={t('bindingDialog.projectLabel')} required>
              <Select
                value={bindingProjectId}
                onChange={(value) => setBindingProjectId(String(value))}
                options={projects.map((project) => ({ value: String(project.id), label: project.name }))}
              />
            </Field>
            <Field label={t('bindingDialog.instanceLabel')} required>
              <Select
                value={bindingInstanceId}
                onChange={(value) => setBindingInstanceId(String(value))}
                options={instances.map((item) => ({ value: String(item.id), label: item.name }))}
              />
            </Field>
            <Field label={t('bindingDialog.namespacesLabel')} required>
              <Textarea
                rows={3}
                value={bindingNamespaces}
                onChange={(event) => setBindingNamespaces(event.target.value)}
                placeholder={t('bindingDialog.namespacesPlaceholder')}
              />
            </Field>
            <Field label={t('bindingDialog.defaultNamespaceLabel')}>
              <Input
                value={bindingDefaultNamespace}
                onChange={(event) => setBindingDefaultNamespace(event.target.value)}
              />
            </Field>
          </div>
        </Dialog>
      </div>
    </SettingsQueryGuard>
  )
}
