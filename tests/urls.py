from django.urls import path

from jwt_auth.views import obtain_jwt_token
from .views import MockView


urlpatterns = (
    path('jwt/', MockView.as_view()),
    path('auth-token/', obtain_jwt_token),
)
