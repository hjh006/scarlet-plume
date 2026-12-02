export interface BedrockCatalogModel {
  arn: string
  id: string
  name: string
  region: string
  publisher: string
  lifecycle: string
}

export const bedrockInventoryBytes = 2 * 1024 * 1024
const modelArn = /^arn:(aws|aws-us-gov):bedrock:([a-z]{2}(?:-[a-z0-9]+){1,3}-[1-9][0-9]?)::foundation-model\/([a-z0-9][a-z0-9.-]{1,151}(?::[a-z0-9-]{1,7}){0,2})$/

export function readBedrockInventory(raw: string): BedrockCatalogModel[] {
  if (new TextEncoder().encode(raw).length > bedrockInventoryBytes) throw new Error('模型清单超过 2 MiB。')
  let value: { modelSummaries?: unknown }
  try { value = JSON.parse(raw) } catch { throw new Error('请选择 AWS CLI 导出的 JSON 模型清单。') }
  if (!Array.isArray(value?.modelSummaries) || value.modelSummaries.length > 1000) throw new Error('模型清单需包含不超过 1000 条 modelSummaries。')
  const models: BedrockCatalogModel[] = []
  const arns = new Set<string>()
  let inventoryRegion = ''
  for (const item of value.modelSummaries) {
    const arn = typeof item?.modelArn === 'string' ? item.modelArn : ''
    const parts = modelArn.exec(arn)
    if (!parts || arn.length > 240 || parts[3] !== item.modelId || String(item.modelId).length > 160 || arns.has(arn)) throw new Error('清单包含无效、重复或不匹配的模型 ARN。')
    const partition = parts[1]!
    const region = parts[2]!
    const id = parts[3]!
    const expectedPartition = region.startsWith('us-gov-') ? 'aws-us-gov' : 'aws'
    if (region.startsWith('cn-') || partition !== expectedPartition || inventoryRegion && inventoryRegion !== region) throw new Error('请选择同一个受支持的区域，请核对 ARN。')
    inventoryRegion = region
    arns.add(arn)
    if (!Array.isArray(item.outputModalities) || !item.outputModalities.includes('TEXT')) continue
    const checkedLabel = (label: unknown, fallback: string) =>
      typeof label === 'string' && label.length > 0 && !/[\r\n\x00]/.test(label) && new TextEncoder().encode(label).length <= 128 ? label : fallback
    models.push({ arn, region, id, name: checkedLabel(item.modelName, id), publisher: checkedLabel(item.providerName, '未报告'),
      lifecycle: item.modelLifecycle?.status === 'ACTIVE' ? 'ACTIVE' : item.modelLifecycle?.status === 'LEGACY' ? 'LEGACY' : '' })
  }
  return models
}
