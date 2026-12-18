import { definePlugin } from '@tasknexus/plugin-sdk'
import { RegistryConsoleLayout } from '@/features/console/registry-console-layout'
import RegistryConsolePage from '@/features/console/pages/registry-console-page'
import RegistryTagDetailPage from '@/features/console/pages/registry-tag-detail-page'
import { RegistrySettingsPanel } from '@/features/settings/registry-settings-panel'
import { RegistryProjectSettingsPanel } from '@/features/settings/registry-project-settings'
import { registryParamControls } from '@/features/workflow/registry-param-controls'
import { registryLocale, registrySettingsLocale } from '@/locales'
import './style.css'

const containerRegistryPlugin = definePlugin({
  id: 'container_registry',
  version: __TASKNEXUS_PLUGIN_VERSION__,
  routes: [
    {
      path: 'container-registry',
      element: <RegistryConsoleLayout />,
      children: [
        {
          index: true,
          handle: { name: 'container-registry-console' },
          element: <RegistryConsolePage />,
        },
        {
          path: 'instances/:instanceId/repositories/:namespace/:repository/tags/:tag',
          handle: { name: 'container-registry-tag-detail' },
          element: <RegistryTagDetailPage />,
        },
      ],
    },
  ],
  navigation: [
    {
      id: 'k8s',
      labelKey: 'pluginNav.group',
      namespace: 'container_registry',
      order: 45,
      items: [
        {
          id: 'container-registry',
          to: '/container-registry',
          labelKey: 'pluginNav.registry',
          namespace: 'container_registry',
          icon: 'icon-[ri--box-3-line]',
          activeIcon: 'icon-[ri--box-3-fill]',
          routeNames: ['container-registry-console', 'container-registry-tag-detail'],
          keywords: 'aliyun acr docker image registry container oci tag',
          permission: 'container_registry.view',
        },
      ],
    },
  ],
  settings: {
    general: [
      {
        key: 'general',
        labelKey: 'nav.general',
        titleKey: 'generalTitle',
        descriptionKey: 'generalDescription',
        namespace: 'containerRegistrySettings',
        icon: 'icon-[ri--box-3-line]',
        wide: true,
        component: RegistrySettingsPanel,
      },
    ],
    project: [
      {
        key: 'container_registry',
        labelKey: 'nav.project',
        titleKey: 'projectTitle',
        descriptionKey: 'projectDescription',
        namespace: 'containerRegistrySettings',
        icon: 'icon-[ri--box-3-line]',
        group: 'integration',
        wide: true,
        component: RegistryProjectSettingsPanel,
      },
    ],
  },
  permissionGroups: [
    {
      key: 'container_registry',
      labelZh: '容器镜像中心',
      labelEn: 'Container Registry',
      permissions: [
        {
          key: 'container_registry.view',
          defaultRole: 'REPORTER',
          labelZh: '查看镜像源、仓库、Tag 与 Layers 详情',
          labelEn: 'View registries, repositories, tags, and layer details',
        },
        {
          key: 'container_registry.pull_token',
          defaultRole: 'DEVELOPER',
          labelZh: '签发 1 小时临时拉取/推送登录令牌',
          labelEn: 'Issue 1-hour temporary pull/push registry tokens',
        },
        {
          key: 'container_registry.operate',
          defaultRole: 'DEVELOPER',
          labelZh: '执行镜像 Retag 晋级、同步 K8s 拉取密钥与预览清理',
          labelEn: 'Retag images, sync K8s pull secrets, and preview retention policies',
        },
        {
          key: 'container_registry.delete',
          defaultRole: 'MAINTAINER',
          labelZh: '删除镜像 Tag 与执行生命周期清理',
          labelEn: 'Delete image tags and execute retention cleanup policies',
        },
        {
          key: 'container_registry.manage',
          defaultRole: 'OWNER',
          labelZh: '管理镜像源凭据、项目命名空间授权、保留策略与 Webhook',
          labelEn: 'Manage registry credentials, project namespace bindings, retention policies, and webhooks',
        },
      ],
    },
  ],
  paramControls: registryParamControls,
  locales: {
    zh: {
      container_registry: registryLocale.zh,
      containerRegistrySettings: registrySettingsLocale.zh,
    },
    en: {
      container_registry: registryLocale.en,
      containerRegistrySettings: registrySettingsLocale.en,
    },
  },
})

export default containerRegistryPlugin
