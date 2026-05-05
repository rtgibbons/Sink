<script setup lang="ts">
import { AlertCircle } from 'lucide-vue-next'
import { toast } from 'vue-sonner'
import { z } from 'zod'

const { t } = useI18n()
const { previewMode } = useRuntimeConfig().public
const { setSession, clearSession, setToken, removeToken } = useAuthToken()

const token = ref('')
const error = ref('')

const LoginSchema = z.object({
  token: z.string().min(1),
})

async function handleSubmit() {
  error.value = ''
  const result = LoginSchema.safeParse({ token: token.value })

  if (!result.success) {
    error.value = t('login.token_required')
    return
  }

  try {
    // 1. Verify the token before persisting it anywhere.
    await $fetch('/api/verify', {
      headers: { Authorization: `Bearer ${token.value}` },
    })

    // 2. Exchange the bearer for an HttpOnly session cookie. The cookie is
    //    set by the server; we only retain the CSRF token in client memory
    //    so we can pass it on state-changing requests.
    const { csrf } = await $fetch<{ csrf: string }>('/api/login', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token.value}` },
    })
    setSession(csrf)

    // 3. Bearer is also kept in localStorage as a fallback for non-cookie
    //    automation paths (toggle-able). Dashboard prefers the session
    //    cookie which is HttpOnly.
    setToken(token.value)

    navigateTo('/dashboard')
  }
  catch (e) {
    clearSession()
    removeToken()
    console.error(e)
    toast.error(t('login.failed'), {
      description: e instanceof Error ? e.message : String(e),
    })
  }
}
</script>

<template>
  <Card class="w-full max-w-sm">
    <CardHeader>
      <CardTitle class="text-2xl">
        {{ $t('login.title') }}
      </CardTitle>
      <CardDescription>
        {{ $t('login.description') }}
      </CardDescription>
    </CardHeader>
    <CardContent class="grid gap-4">
      <form class="space-y-6" @submit.prevent="handleSubmit">
        <!-- Hidden username field for password managers -->
        <Input
          type="text"
          name="username"
          autocomplete="username"
          value="root"
          readonly
          class="sr-only"
          tabindex="-1"
          aria-hidden="true"
        />
        <FieldGroup>
          <Field :data-invalid="!!error">
            <FieldLabel for="token">
              {{ $t('login.token_label') }}
            </FieldLabel>
            <Input
              id="token"
              v-model="token"
              type="password"
              name="password"
              autocomplete="current-password"
              placeholder="********"
              :aria-invalid="!!error"
            />
            <FieldError v-if="error" :errors="[error]" />
          </Field>
        </FieldGroup>

        <Alert v-if="previewMode">
          <AlertCircle class="h-4 w-4" />
          <AlertTitle>{{ $t('login.tips') }}</AlertTitle>
          <AlertDescription>
            {{ $t('login.preview_token') }}
          </AlertDescription>
        </Alert>

        <Button class="w-full" type="submit">
          {{ $t('login.submit') }}
        </Button>
      </form>
    </CardContent>
  </Card>
</template>
