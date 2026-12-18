import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  Input,
  Select,
  type PluginParamControlDefinition,
  type PluginParamControlInputProps,
} from '@tasknexus/plugin-sdk'
import { registryApi, registryKeys } from '@/service/registry-api'

function RegistryImageTagParamInput({
  value,
  onChange,
  placeholder,
  projectId,
  disabled,
}: PluginParamControlInputProps) {
  const [selectedRepository, setSelectedRepository] = useState('')

  const instancesQuery = useQuery({
    queryKey: registryKeys.instances(projectId),
    queryFn: () => registryApi.listInstances(projectId),
  })
  const defaultInstance =
    (instancesQuery.data ?? []).find((item) => item.is_default) ?? instancesQuery.data?.[0]

  const repositoriesQuery = useQuery({
    queryKey: registryKeys.repositories(
      defaultInstance?.id ?? 0,
      defaultInstance?.default_namespace ?? '',
      '',
      projectId,
    ),
    queryFn: () =>
      registryApi.listRepositories(
        defaultInstance!.id,
        defaultInstance!.default_namespace || '',
        '',
        projectId,
      ),
    enabled: Boolean(defaultInstance?.id),
  })
  const repositories = repositoriesQuery.data ?? []
  const activeRepository =
    repositories.find((item) => item.full_name === selectedRepository) ?? repositories[0]

  const tagsQuery = useQuery({
    queryKey: registryKeys.tags(
      defaultInstance?.id ?? 0,
      activeRepository?.namespace ?? '',
      activeRepository?.name ?? '',
      projectId,
    ),
    queryFn: () =>
      registryApi.listTags(
        defaultInstance!.id,
        activeRepository!.namespace,
        activeRepository!.name,
        projectId,
      ),
    enabled: Boolean(defaultInstance?.id && activeRepository?.namespace && activeRepository?.name),
  })
  const tags = tagsQuery.data?.items ?? []

  if (!defaultInstance || repositories.length === 0) {
    return (
      <Input
        value={String(value ?? '')}
        onChange={(event) => onChange(event.target.value)}
        disabled={disabled}
        placeholder={placeholder || '例如：registry.cn-hangzhou.aliyuncs.com/ns/app:v1.0.0'}
      />
    )
  }

  return (
    <div className="flex flex-col gap-2">
      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
        <Select
          size="small"
          value={activeRepository?.full_name ?? ''}
          onChange={(nextValue) => setSelectedRepository(String(nextValue))}
          disabled={disabled}
          placeholder="选择镜像仓库"
          options={repositories.map((item) => ({
            value: item.full_name,
            label: item.full_name,
          }))}
        />
        <Select
          size="small"
          value={String(value ?? '')}
          onChange={(nextValue) => onChange(String(nextValue))}
          disabled={disabled || tags.length === 0}
          placeholder={tags.length > 0 ? '选择镜像 Tag' : '暂无可用 Tag'}
          options={tags.map((item) => ({
            value: item.image_uri,
            label: item.tag,
          }))}
        />
      </div>
      <Input
        size="small"
        value={String(value ?? '')}
        onChange={(event) => onChange(event.target.value)}
        disabled={disabled}
        placeholder={placeholder || '或手动输入完整镜像 URI'}
      />
    </div>
  )
}

export const registryParamControls: PluginParamControlDefinition[] = [
  {
    type: 'registry_image_tag',
    labelKey: 'workflow.paramImageTag',
    namespace: 'container_registry',
    supportedValueTypes: ['string'],
    inputComponent: RegistryImageTagParamInput,
  },
]
