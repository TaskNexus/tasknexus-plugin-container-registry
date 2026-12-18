import { useQuery } from '@tanstack/react-query'
import { useNavigate } from 'react-router'
import {
  Badge,
  Button,
  Card,
  EmptyState,
  Loading,
  buildPluginConfigPath,
  usePermission,
  type PluginProjectSettingsSectionProps,
} from '@tasknexus/plugin-sdk'
import { providerDisplayLabel, registryApi, registryKeys } from '@/service/registry-api'

export function RegistryProjectSettingsPanel({ projectId }: PluginProjectSettingsSectionProps) {
  const navigate = useNavigate()
  const canManage = usePermission('container_registry.manage')
  const bindingsQuery = useQuery({
    queryKey: registryKeys.bindings(projectId),
    queryFn: () => registryApi.listBindings(projectId),
  })

  if (bindingsQuery.isLoading) {
    return <Loading label="正在加载当前项目的容器镜像中心授权..." />
  }

  const bindings = bindingsQuery.data ?? []

  if (bindings.length === 0) {
    return (
      <EmptyState
        icon="icon-[ri--box-3-line]"
        title="当前项目尚未绑定容器镜像源"
        description="联系平台管理员在全局插件设置中为该项目分配可访问的镜像源与命名空间白名单。"
        action={
          canManage ? (
            <Button onClick={() => navigate(buildPluginConfigPath('container_registry'))}>前往管理镜像源授权</Button>
          ) : undefined
        }
      />
    )
  }

  return (
    <div className="flex flex-col gap-3">
      {bindings.map((binding) => (
        <Card key={binding.id} className="flex flex-wrap items-center justify-between gap-3 p-4">
          <div className="flex flex-col gap-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-sm font-semibold text-text-primary">{binding.instance_name}</span>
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
                {providerDisplayLabel(binding.instance_provider)}
              </Badge>
            </div>
            <div className="flex flex-wrap items-center gap-1.5 text-xs text-text-secondary">
              <span>授权命名空间：</span>
              {binding.allowed_namespaces.map((pattern) => (
                <Badge key={pattern} tone="gray" size="small">
                  {pattern}
                </Badge>
              ))}
            </div>
          </div>
          <div className="flex items-center gap-2">
            {binding.default_namespace ? (
              <Badge tone="gray" size="small">
                默认：{binding.default_namespace}
              </Badge>
            ) : null}
            <Button
              size="small"
              variant="secondary"
              onClick={() => navigate(`/container-registry?instanceId=${binding.instance}`)}
            >
              打开镜像中心
            </Button>
          </div>
        </Card>
      ))}
    </div>
  )
}
