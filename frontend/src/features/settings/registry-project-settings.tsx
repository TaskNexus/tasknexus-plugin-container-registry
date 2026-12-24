import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { useNavigate } from 'react-router'
import {
  Badge,
  Button,
  EmptyState,
  Panel,
  SettingsQueryGuard,
  SettingsSection,
  buildPluginConfigPath,
  usePermission,
  type PluginProjectSettingsSectionProps,
} from '@tasknexus/plugin-sdk'
import { registryApi, registryKeys } from '@/service/registry-api'

export function RegistryProjectSettingsPanel({ projectId }: PluginProjectSettingsSectionProps) {
  const { t } = useTranslation('containerRegistrySettings')
  const navigate = useNavigate()
  const canManage = usePermission('container_registry.manage')
  const bindingsQuery = useQuery({
    queryKey: registryKeys.bindings(projectId),
    queryFn: () => registryApi.listBindings(projectId),
  })

  const bindings = bindingsQuery.data ?? []

  return (
    <SettingsQueryGuard
      isLoading={bindingsQuery.isLoading}
      isError={bindingsQuery.isError}
      error={bindingsQuery.error}
      errorTitle={t('project.loadFailed')}
      onRetry={() => void bindingsQuery.refetch()}
    >
      <SettingsSection
        icon="icon-[ri--box-3-line]"
        iconTone="accent"
        title={t('project.sectionTitle')}
        description={t('project.sectionDescription')}
        badge={
          <Badge tone="gray" size="small" className="tabular-nums">
            {bindings.length}
          </Badge>
        }
        actions={
          canManage ? (
            <Button
              size="small"
              variant="secondary"
              onClick={() => navigate(buildPluginConfigPath('container_registry'))}
            >
              <span className="icon-[ri--settings-3-line] size-3.5" />
              {t('project.manageAccess')}
            </Button>
          ) : undefined
        }
      >
        {bindings.length === 0 ? (
          <EmptyState
            icon="icon-[ri--box-3-line]"
            title={t('project.emptyTitle')}
            description={t('project.emptyDescription')}
          />
        ) : (
          <div className="grid grid-cols-1 gap-3.5 md:grid-cols-2 2xl:grid-cols-3">
            {bindings.map((binding) => (
              <Panel
                key={binding.id}
                className="flex flex-col justify-between gap-3 p-4"
              >
                <div className="flex min-w-0 flex-col gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-text-primary system-sm-semibold">{binding.instance_name}</span>
                    <Badge
                      tone={
                        binding.instance_provider === 'aliyun_acr_enterprise'
                          ? 'blue'
                          : binding.instance_provider === 'aliyun_acr_personal'
                            ? 'orange'
                            : 'gray'
                      }
                      size="small"
                    >
                      {t(`providers.${binding.instance_provider}`)}
                    </Badge>
                    {binding.default_namespace ? (
                      <Badge tone="gray" size="small">
                        {t('project.defaultNamespace', { namespace: binding.default_namespace })}
                      </Badge>
                    ) : null}
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5 text-text-secondary system-xs-regular">
                    <span>{t('project.allowedNamespaces')}</span>
                    {binding.allowed_namespaces.map((pattern) => (
                      <Badge key={pattern} tone="gray" size="small">
                        {pattern}
                      </Badge>
                    ))}
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  <Button
                    size="small"
                    variant="secondary"
                    onClick={() => navigate(`/container-registry?instanceId=${binding.instance}`)}
                  >
                    <span className="icon-[ri--external-link-line] size-3.5" />
                    {t('project.openConsole')}
                  </Button>
                </div>
              </Panel>
            ))}
          </div>
        )}
      </SettingsSection>
    </SettingsQueryGuard>
  )
}
