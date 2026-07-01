from django.urls import path

from jwt_auth.views import (
    obtain_jwt_token,
    refresh_jwt_token,
    invalidate_jwt_token,
)
from .views import MockView


urlpatterns = (
    path('jwt/', MockView.as_view()),
    path('auth-token/', obtain_jwt_token),
    path('refresh-token/', refresh_jwt_token),
    path('invalidate-token/', invalidate_jwt_token),
)
