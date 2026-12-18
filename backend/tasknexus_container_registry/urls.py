from django.urls import path

from . import views

urlpatterns = [
    path("instances/", views.RegistryInstanceListCreateView.as_view(), name="registry-instances"),
    path("instances/<int:instance_id>/", views.RegistryInstanceDetailView.as_view(), name="registry-instance-detail"),
    path("instances/<int:instance_id>/test/", views.RegistryInstanceTestView.as_view(), name="registry-instance-test"),
    path("instances/<int:instance_id>/auth-token/", views.RegistryAuthTokenView.as_view(), name="registry-auth-token"),
    path("instances/<int:instance_id>/namespaces/", views.RegistryNamespacesView.as_view(), name="registry-namespaces"),
    path("instances/<int:instance_id>/repositories/", views.RegistryRepositoriesView.as_view(), name="registry-repositories"),
    path(
        "instances/<int:instance_id>/repositories/<str:namespace>/<str:repository>/tags/",
        views.RegistryTagsView.as_view(),
        name="registry-tags",
    ),
    path(
        "instances/<int:instance_id>/repositories/<str:namespace>/<str:repository>/tags/<str:tag>/",
        views.RegistryTagDetailView.as_view(),
        name="registry-tag-detail",
    ),
    path(
        "instances/<int:instance_id>/repositories/<str:namespace>/<str:repository>/tags/<str:tag>/retag/",
        views.RegistryTagRetagView.as_view(),
        name="registry-tag-retag",
    ),
    path(
        "instances/<int:instance_id>/sync-k8s-secret/",
        views.RegistrySyncK8sPullSecretView.as_view(),
        name="registry-sync-k8s-secret",
    ),
    path("k8s-integration/", views.RegistryK8sIntegrationView.as_view(), name="registry-k8s-integration"),
    path("bindings/", views.RegistryBindingListCreateView.as_view(), name="registry-bindings"),
    path("bindings/<int:binding_id>/", views.RegistryBindingDetailView.as_view(), name="registry-binding-detail"),
    path("retention-policies/", views.RegistryRetentionPolicyListCreateView.as_view(), name="registry-retention-policies"),
    path(
        "retention-policies/<int:policy_id>/",
        views.RegistryRetentionPolicyDetailView.as_view(),
        name="registry-retention-policy-detail",
    ),
    path(
        "retention-policies/<int:policy_id>/run/",
        views.RegistryRetentionPolicyRunView.as_view(),
        name="registry-retention-policy-run",
    ),
    path("webhook-rules/", views.RegistryWebhookRuleListCreateView.as_view(), name="registry-webhook-rules"),
    path("webhook-rules/<int:rule_id>/", views.RegistryWebhookRuleDetailView.as_view(), name="registry-webhook-rule-detail"),
    path("webhooks/<slug:slug>/", views.RegistryWebhookReceiveView.as_view(), name="registry-webhook-receive"),
    path("audit-logs/", views.RegistryAuditLogListView.as_view(), name="registry-audit-logs"),
]
