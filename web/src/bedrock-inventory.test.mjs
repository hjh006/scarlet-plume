import assert from 'node:assert/strict'
import { test } from 'node:test'
import { readBedrockInventory } from './bedrock-inventory.ts'

const model = {
  modelArn: 'arn:aws:bedrock:us-west-2::foundation-model/vendor.example-v1:0',
  modelId: 'vendor.example-v1:0', modelName: 'Example', providerName: 'Vendor',
  outputModalities: ['TEXT'], modelLifecycle: { status: 'ACTIVE' },
}
const file = (...modelSummaries) => JSON.stringify({modelSummaries})

test('Bedrock import projects bounded foundation metadata from one region', () => {
  const imageOnly = {...model, modelId:'vendor.image', modelArn:'arn:aws:bedrock:us-west-2::foundation-model/vendor.image', outputModalities:['IMAGE']}
  assert.deepEqual(readBedrockInventory(file({...model, apiKey:'fixture-secret'}, imageOnly)), [{
    arn:model.modelArn, id:model.modelId, name:'Example', region:'us-west-2', publisher:'Vendor', lifecycle:'ACTIVE',
  }])
  assert.throws(() => readBedrockInventory(file(model, model)), /重复/)
  assert.throws(() => readBedrockInventory(file({...model, modelId:'other'})), /不匹配/)
  assert.throws(() => readBedrockInventory(file(model, {...model, modelArn:model.modelArn.replace('us-west-2','us-east-1')})), /核对 ARN/)
})
