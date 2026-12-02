// This file is part of midnight-zk.
// Copyright (C) Midnight Foundation
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 (the "License");
// You may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Single-request Vulkan compute context for the fixed-coset benchmark.
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vulkan/vulkan.h>
#include "shader.h"

#define SCALAR_BYTES 32u
#define TW_BYTES (4096u * SCALAR_BYTES)
#define CHECK(call) do { VkResult result = (call); if (result != VK_SUCCESS) {     fprintf(stderr, "midnight_vulkan_error call=%s code=%d\n", #call, result); goto fail; } } while (0)

typedef struct {
    VkBuffer buffer;
    VkDeviceMemory memory;
    void *mapped;
    VkDeviceSize allocated;
} Buffer;
typedef struct {
    VkInstance instance;
    VkPhysicalDevice physical;
    VkDevice device;
    VkQueue queue;
    VkPipelineLayout layout;
    VkDescriptorSetLayout descriptors;
    VkShaderModule shader;
    VkPipeline pipeline;
    VkDescriptorPool pool;
    VkDescriptorSet sets[2];
    VkCommandPool commands;
    VkCommandBuffer command;
    VkFence fence;
    VkPhysicalDeviceMemoryProperties memory;
    Buffer vectors[2], twiddles;
    unsigned log_n;
    unsigned completed;
} Context;

static void delete_buffer(Context *c, Buffer *b) {
    if (b->mapped) vkUnmapMemory(c->device, b->memory);
    if (b->buffer) vkDestroyBuffer(c->device, b->buffer, NULL);
    if (b->memory) vkFreeMemory(c->device, b->memory, NULL);
}
void midnight_vk_close(Context *c) {
    if (!c) return;
    if (c->device) {
        vkDeviceWaitIdle(c->device);
        fprintf(stderr, "midnight_vulkan_cleanup transforms=%u allocatedBytes=%llu\n",
                c->completed, (unsigned long long)(c->vectors[0].allocated +
                c->vectors[1].allocated + c->twiddles.allocated));
        delete_buffer(c, &c->twiddles);
        delete_buffer(c, &c->vectors[1]);
        delete_buffer(c, &c->vectors[0]);
        if (c->fence) vkDestroyFence(c->device, c->fence, NULL);
        if (c->commands) vkDestroyCommandPool(c->device, c->commands, NULL);
        if (c->pool) vkDestroyDescriptorPool(c->device, c->pool, NULL);
        if (c->pipeline) vkDestroyPipeline(c->device, c->pipeline, NULL);
        if (c->shader) vkDestroyShaderModule(c->device, c->shader, NULL);
        if (c->layout) vkDestroyPipelineLayout(c->device, c->layout, NULL);
        if (c->descriptors) vkDestroyDescriptorSetLayout(c->device, c->descriptors, NULL);
        vkDestroyDevice(c->device, NULL);
    }
    if (c->instance) vkDestroyInstance(c->instance, NULL);
    free(c);
}
static bool new_buffer(Context *c, Buffer *buffer, VkDeviceSize bytes) {
    VkBufferCreateInfo info = {
        .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, .size = bytes,
        .usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT, .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
    };
    CHECK(vkCreateBuffer(c->device, &info, NULL, &buffer->buffer));
    VkMemoryRequirements needs;
    vkGetBufferMemoryRequirements(c->device, buffer->buffer, &needs);
    if (needs.size > bytes + (1u << 20)) goto fail;
    uint32_t type = UINT32_MAX;
    const VkMemoryPropertyFlags required = VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                           VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
    for (uint32_t i = 0; i < c->memory.memoryTypeCount; ++i) {
        const VkMemoryPropertyFlags flags = c->memory.memoryTypes[i].propertyFlags;
        if (!(needs.memoryTypeBits & (1u << i)) || (flags & required) != required) continue;
        type = i;
        if (flags & VK_MEMORY_PROPERTY_HOST_CACHED_BIT) break;
    }
    if (type == UINT32_MAX) goto fail;
    VkMemoryAllocateInfo allocate = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, .allocationSize = needs.size,
        .memoryTypeIndex = type,
    };
    CHECK(vkAllocateMemory(c->device, &allocate, NULL, &buffer->memory));
    buffer->allocated = needs.size;
    CHECK(vkBindBufferMemory(c->device, buffer->buffer, buffer->memory, 0));
    CHECK(vkMapMemory(c->device, buffer->memory, 0, bytes, 0, &buffer->mapped));
    return true;
fail:
    return false;
}
Context *midnight_vk_open(unsigned log_n, const void *twiddles, unsigned local_size) {
    if (log_n < 12u || log_n > 22u || !twiddles) return NULL;
    const uint32_t *shader_code;
    size_t shader_bytes;
    switch (local_size) {
        case 128: shader_code = NTT_SHADER_128; shader_bytes = sizeof(NTT_SHADER_128); break;
        case 256: shader_code = NTT_SHADER_256; shader_bytes = sizeof(NTT_SHADER_256); break;
        default: return NULL;
    }
    Context *c = calloc(1, sizeof(*c));
    if (!c) return NULL;
    c->log_n = log_n;
    VkDeviceSize bytes = (VkDeviceSize)SCALAR_BYTES << log_n;
    VkApplicationInfo application = {
        .sType = VK_STRUCTURE_TYPE_APPLICATION_INFO, .pApplicationName = "Ledger 9 Vulkan benchmark",
        .apiVersion = VK_API_VERSION_1_1,
    };
    VkInstanceCreateInfo instance = {
        .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, .pApplicationInfo = &application,
    };
    CHECK(vkCreateInstance(&instance, NULL, &c->instance));
    uint32_t count = 0;
    VkPhysicalDevice devices[16];
    CHECK(vkEnumeratePhysicalDevices(c->instance, &count, NULL));
    if (!count || count > 16u) goto fail;
    CHECK(vkEnumeratePhysicalDevices(c->instance, &count, devices));
    VkPhysicalDeviceProperties properties;
    uint32_t family = UINT32_MAX;
    for (uint32_t i = 0; i < count && family == UINT32_MAX; ++i) {
        VkPhysicalDeviceFeatures features;
        vkGetPhysicalDeviceFeatures(devices[i], &features);
        vkGetPhysicalDeviceProperties(devices[i], &properties);
        if (!features.shaderInt64 || properties.apiVersion < VK_API_VERSION_1_1 ||
            properties.deviceType == VK_PHYSICAL_DEVICE_TYPE_CPU ||
            properties.limits.maxStorageBufferRange < bytes ||
            properties.limits.maxComputeSharedMemorySize < 16384u ||
            properties.limits.maxComputeWorkGroupCount[0] < ((1u << log_n) >> 9u) ||
            properties.limits.maxComputeWorkGroupSize[0] < local_size ||
            properties.limits.maxComputeWorkGroupInvocations < local_size) continue;
        uint32_t families = 0;
        VkQueueFamilyProperties queues[32];
        vkGetPhysicalDeviceQueueFamilyProperties(devices[i], &families, NULL);
        if (!families || families > 32u) continue;
        vkGetPhysicalDeviceQueueFamilyProperties(devices[i], &families, queues);
        for (uint32_t j = 0; j < families; ++j) {
            if (queues[j].queueCount && (queues[j].queueFlags & VK_QUEUE_COMPUTE_BIT)) {
                family = j;
                c->physical = devices[i];
                break;
            }
        }
    }
    if (family == UINT32_MAX) goto fail;
    float priority = 1.0f;
    VkDeviceQueueCreateInfo queue = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, .queueFamilyIndex = family,
        .queueCount = 1, .pQueuePriorities = &priority,
    };
    VkPhysicalDeviceFeatures requested = {.shaderInt64 = VK_TRUE};
    VkDeviceCreateInfo device = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, .queueCreateInfoCount = 1,
        .pQueueCreateInfos = &queue, .pEnabledFeatures = &requested,
    };
    CHECK(vkCreateDevice(c->physical, &device, NULL, &c->device));
    vkGetDeviceQueue(c->device, family, 0, &c->queue);
    vkGetPhysicalDeviceMemoryProperties(c->physical, &c->memory);
    VkDescriptorSetLayoutBinding bindings[3];
    for (uint32_t i = 0; i < 3; ++i) bindings[i] = (VkDescriptorSetLayoutBinding){
        .binding = i, .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, .descriptorCount = 1,
        .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT,
    };
    VkDescriptorSetLayoutCreateInfo descriptors = {
        .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO, .bindingCount = 3,
        .pBindings = bindings,
    };
    CHECK(vkCreateDescriptorSetLayout(c->device, &descriptors, NULL, &c->descriptors));
    VkPushConstantRange range = {.stageFlags = VK_SHADER_STAGE_COMPUTE_BIT, .size = 4u * sizeof(uint32_t)};
    VkPipelineLayoutCreateInfo layout = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO, .setLayoutCount = 1,
        .pSetLayouts = &c->descriptors, .pushConstantRangeCount = 1, .pPushConstantRanges = &range,
    };
    CHECK(vkCreatePipelineLayout(c->device, &layout, NULL, &c->layout));
    VkShaderModuleCreateInfo shader = {
        .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO, .codeSize = shader_bytes, .pCode = shader_code,
    };
    CHECK(vkCreateShaderModule(c->device, &shader, NULL, &c->shader));
    VkComputePipelineCreateInfo pipeline = {
        .sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO,
        .stage = {.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
            .stage = VK_SHADER_STAGE_COMPUTE_BIT, .module = c->shader, .pName = "main"},
        .layout = c->layout,
    };
    CHECK(vkCreateComputePipelines(c->device, VK_NULL_HANDLE, 1, &pipeline, NULL, &c->pipeline));
    if (!new_buffer(c, &c->vectors[0], bytes) || !new_buffer(c, &c->vectors[1], bytes) ||
        !new_buffer(c, &c->twiddles, TW_BYTES)) goto fail;
    memcpy(c->twiddles.mapped, twiddles, TW_BYTES);
    VkDescriptorPoolSize pool_size = {.type = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, .descriptorCount = 6};
    VkDescriptorPoolCreateInfo pool = {
        .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO, .maxSets = 2, .poolSizeCount = 1,
        .pPoolSizes = &pool_size,
    };
    CHECK(vkCreateDescriptorPool(c->device, &pool, NULL, &c->pool));
    VkDescriptorSetLayout layouts[2] = {c->descriptors, c->descriptors};
    VkDescriptorSetAllocateInfo allocate = {
        .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO, .descriptorPool = c->pool,
        .descriptorSetCount = 2, .pSetLayouts = layouts,
    };
    CHECK(vkAllocateDescriptorSets(c->device, &allocate, c->sets));
    for (unsigned i = 0; i < 2; ++i) {
        VkDescriptorBufferInfo info[3] = {{.buffer = c->vectors[i].buffer, .range = bytes},
            {.buffer = c->vectors[1u-i].buffer, .range = bytes},
            {.buffer = c->twiddles.buffer, .range = TW_BYTES}};
        VkWriteDescriptorSet writes[3];
        for (uint32_t j = 0; j < 3; ++j) writes[j] = (VkWriteDescriptorSet){
            .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, .dstSet = c->sets[i], .dstBinding = j,
            .descriptorCount = 1, .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, .pBufferInfo = &info[j],
        };
        vkUpdateDescriptorSets(c->device, 3, writes, 0, NULL);
    }
    VkCommandPoolCreateInfo pool_info = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO, .queueFamilyIndex = family,
    };
    CHECK(vkCreateCommandPool(c->device, &pool_info, NULL, &c->commands));
    VkCommandBufferAllocateInfo command = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, .commandPool = c->commands,
        .level = VK_COMMAND_BUFFER_LEVEL_PRIMARY, .commandBufferCount = 1,
    };
    CHECK(vkAllocateCommandBuffers(c->device, &command, &c->command));
    VkCommandBufferBeginInfo begin = {.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO};
    CHECK(vkBeginCommandBuffer(c->command, &begin));
    vkCmdBindPipeline(c->command, VK_PIPELINE_BIND_POINT_COMPUTE, c->pipeline);
    unsigned passes = (log_n + 7u) / 8u;
    unsigned done = 0;
    for (unsigned i = 0; i < passes; ++i) {
        uint32_t radix = (log_n - done + passes - i - 1u) / (passes - i);
        uint32_t push[4] = {log_n, radix, done, 9u - radix};
        VkDescriptorSet set = c->sets[i & 1u];
        vkCmdBindDescriptorSets(c->command, VK_PIPELINE_BIND_POINT_COMPUTE, c->layout, 0, 1, &set, 0, NULL);
        vkCmdPushConstants(c->command, c->layout, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(push), push);
        vkCmdDispatch(c->command, 1u << (log_n - 9u), 1, 1);
        VkMemoryBarrier barrier = {.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
            .srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT,
            .dstAccessMask = i + 1u == passes ? VK_ACCESS_HOST_READ_BIT :
                                               VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_SHADER_WRITE_BIT,
        };
        vkCmdPipelineBarrier(c->command, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
            i + 1u == passes ? VK_PIPELINE_STAGE_HOST_BIT : VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
            0, 1, &barrier, 0, NULL, 0, NULL);
        done += radix;
    }
    CHECK(vkEndCommandBuffer(c->command));
    VkFenceCreateInfo fence = {.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO};
    CHECK(vkCreateFence(c->device, &fence, NULL, &c->fence));
    fprintf(stderr, "midnight_vulkan_open device=\"%s\" k=%u bytes=%llu passes=%u localSize=%u\n",
        properties.deviceName, log_n,
        (unsigned long long)(c->vectors[0].allocated + c->vectors[1].allocated + c->twiddles.allocated), passes, local_size);
    return c;
fail:
    midnight_vk_close(c);
    return NULL;
}
bool midnight_vk_forward(Context *c, void *values, size_t count) {
    if (!c || !values || count != (1u << c->log_n)) return false;
    VkSubmitInfo info = {.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
        .commandBufferCount = 1, .pCommandBuffers = &c->command};
    size_t bytes = count * SCALAR_BYTES;
    memcpy(c->vectors[0].mapped, values, bytes);
    CHECK(vkResetFences(c->device, 1, &c->fence));
    CHECK(vkQueueSubmit(c->queue, 1, &info, c->fence));
    CHECK(vkWaitForFences(c->device, 1, &c->fence, VK_TRUE, UINT64_MAX));
    unsigned passes = (c->log_n + 7u) / 8u;
    memcpy(values, c->vectors[passes & 1u].mapped, bytes);
    ++c->completed;
    return true;
fail:
    return false;
}
