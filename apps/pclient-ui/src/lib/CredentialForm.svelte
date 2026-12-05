<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";

  let {
    configPath,
    chainId,
    hopIndex,
    stored,
    onSaved,
  }: {
    configPath: string;
    chainId: string;
    hopIndex: number;
    stored: boolean;
    onSaved: () => void | Promise<void>;
  } = $props();

  let username = $state("");
  let password = $state("");
  let busy = $state(false);
  let error = $state("");

  async function save() {
    busy = true;
    error = "";
    try {
      await invoke("save_credential", {
        configPath,
        chainId,
        hopIndex,
        username,
        password,
      });
      username = "";
      password = "";
      await onSaved();
    } catch (cause) {
      error = String(cause);
    } finally {
      busy = false;
    }
  }

  async function remove() {
    busy = true;
    error = "";
    try {
      await invoke("clear_credential", { configPath, chainId, hopIndex });
      await onSaved();
    } catch (cause) {
      error = String(cause);
    } finally {
      busy = false;
    }
  }
</script>

<div class="credential">
  <div class="credential-head">
    <span>{stored ? "Stored in the OS keyring" : "Not stored"}</span>
    {#if stored}
      <button class="text danger" type="button" disabled={busy} onclick={remove}>
        Remove
      </button>
    {/if}
  </div>
  <div class="fields">
    <label>
      <span>Username</span>
      <input bind:value={username} autocomplete="username" disabled={busy} />
    </label>
    <label>
      <span>Password</span>
      <input
        bind:value={password}
        type="password"
        autocomplete="current-password"
        disabled={busy}
      />
    </label>
    <button type="button" disabled={busy || !username || !password} onclick={save}>
      {stored ? "Replace" : "Save"}
    </button>
  </div>
  {#if error}<p class="inline-error">{error}</p>{/if}
</div>
