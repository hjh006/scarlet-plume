<script setup lang="ts">
import { ref, shallowRef } from 'vue'
import { bedrockInventoryBytes, readBedrockInventory, type BedrockCatalogModel } from './bedrock-inventory'

const props = defineProps<{ canStage: boolean; known: string[] }>()
const emit = defineEmits<{ stage: [model: BedrockCatalogModel] }>()
const models = shallowRef<BedrockCatalogModel[]>([])
const selection = ref('')
const state = ref('')
const error = ref('')
let generation = 0

async function importInventory(event: Event) {
  const input = event.target as HTMLInputElement
  const file = input.files?.item(0)
  input.value = ''
  if (!file) return
  const current = ++generation
  models.value = []
  selection.value = ''
  error.value = ''
  state.value = '正在核对清单…'
  try {
    if (file.size > bedrockInventoryBytes) throw new Error('模型清单超过 2 MiB。')
    const result = readBedrockInventory(await file.text())
    if (current !== generation) return
    models.value = result
    state.value = result.length ? `发现 ${result.length} 个声明支持文本输出的基础模型。` : '本清单没有声明支持文本输出的基础模型。'
  } catch (cause) {
    if (current !== generation) return
    state.value = ''
    error.value = cause instanceof Error ? cause.message : '模型清单读取失败。'
  }
}

function stage() {
  const model = models.value.find(item => item.arn === selection.value)
  if (props.canStage && model && !props.known.includes(model.arn)) emit('stage', model)
}
</script>

<template>
  <details class="panel ai-security-body">
    <summary>导入 Amazon Bedrock 模型清单</summary>
    <p class="table-secondary">读取 AWS 区域模型清单，核对上游标识后加入停用草稿。目录声明与网关实测分别记录。</p>
    <div class="ai-security-fields">
      <label class="field">区域模型清单<input type="file" accept=".json,application/json" @change="importInventory"></label>
      <template v-if="models.length">
        <label class="field">选择基础模型<select v-model="selection">
          <option value="">请选择</option>
          <option v-for="model in models" :key="model.arn" :value="model.arn" :disabled="known.includes(model.arn)">
            {{ model.name }} · {{ model.region }}{{ model.lifecycle === 'LEGACY' ? ' · 旧版本' : '' }}{{ known.includes(model.arn) ? ' · 已在目录' : '' }}
          </option>
        </select></label>
        <button v-if="canStage" class="button button-secondary" type="button" :disabled="!selection || known.includes(selection)" @click="stage">加入停用草稿</button>
      </template>
    </div>
    <p v-if="state" class="table-secondary" role="status">{{ state }}</p>
    <p v-if="error" class="message message-error" role="alert">{{ error }}</p>
  </details>
</template>
