// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright 2020, 2023 NXP
 * Copyright 2024 Mathieu Othacehe <othacehe@gnu.org>
 *
 */

#include <asm/io.h>
#include <asm/mach-imx/sys_proto.h>
#include <asm/mach-imx/ele_api.h>
#include <dm.h>
#include <malloc.h>
#include <linux/sizes.h>
#include <memalign.h>
#include <misc.h>
#include <command.h>
#include <vsprintf.h>
#include <cpu_func.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <asm/cache.h>

DECLARE_GLOBAL_DATA_PTR;

static u32 compute_crc(const struct ele_msg *msg)
{
	u32 crc = 0;
	size_t i = 0;
	u32 *data = (u32 *)msg;

	for (i = 0; i < (msg->size - 1); i++)
		crc ^= data[i];

	return crc;
}

int ele_release_rdc(u8 core_id, u8 xrdc, u32 *response)
{
	struct udevice *dev = gd->arch.ele_dev;
	int size = sizeof(struct ele_msg);
	struct ele_msg msg;
	int ret;

	if (!dev) {
		printf("ele dev is not initialized\n");
		return -ENODEV;
	}

	msg.version = ELE_VERSION;
	msg.tag = ELE_CMD_TAG;
	msg.size = 2;
	msg.command = ELE_RELEASE_RDC_REQ;
	switch (xrdc) {
	case 0:
		msg.data[0] = (0x74 << 8) | core_id;
		break;
	case 1:
		msg.data[0] = (0x78 << 8) | core_id;
		break;
	case 2:
		msg.data[0] = (0x82 << 8) | core_id;
		break;
	case 3:
		msg.data[0] = (0x86 << 8) | core_id;
		break;
	default:
		printf("Error: wrong xrdc index %u\n", xrdc);
		return -EINVAL;
	}

	ret = misc_call(dev, false, &msg, size, &msg, size);
	if (ret)
		printf("Error: %s: ret %d, core id %u, response 0x%x\n",
		       __func__, ret, core_id, msg.data[0]);

	if (response)
		*response = msg.data[0];

	return ret;
}

int ele_auth_oem_ctnr(ulong ctnr_addr, u32 *response)
{
	struct udevice *dev = gd->arch.ele_dev;
	int size = sizeof(struct ele_msg);
	struct ele_msg msg;
	int ret;

	if (!dev) {
		printf("ele dev is not initialized\n");
		return -ENODEV;
	}

	msg.version = ELE_VERSION;
	msg.tag = ELE_CMD_TAG;
	msg.size = 3;
	msg.command = ELE_OEM_CNTN_AUTH_REQ;
	msg.data[0] = upper_32_bits(ctnr_addr);
	msg.data[1] = lower_32_bits(ctnr_addr);

	ret = misc_call(dev, false, &msg, size, &msg, size);
	if (ret)
		printf("Error: %s: ret %d, cntr_addr 0x%lx, response 0x%x\n",
		       __func__, ret, ctnr_addr, msg.data[0]);

	if (response)
		*response = msg.data[0];

	return ret;
}

int ele_release_container(u32 *response)
{
	struct udevice *dev = gd->arch.ele_dev;
	int size = sizeof(struct ele_msg);
	struct ele_msg msg;
	int ret;

	if (!dev) {
		printf("ele dev is not initialized\n");
		return -ENODEV;
	}

	msg.version = ELE_VERSION;
	msg.tag = ELE_CMD_TAG;
	msg.size = 1;
	msg.command = ELE_RELEASE_CONTAINER_REQ;

	ret = misc_call(dev, false, &msg, size, &msg, size);
	if (ret)
		printf("Error: %s: ret %d, response 0x%x\n",
		       __func__, ret, msg.data[0]);

	if (response)
		*response = msg.data[0];

	return ret;
}

int ele_verify_image(u32 img_id, u32 *response)
{
	struct udevice *dev = gd->arch.ele_dev;
	int size = sizeof(struct ele_msg);
	struct ele_msg msg;
	int ret;

	if (!dev) {
		printf("ele dev is not initialized\n");
		return -ENODEV;
	}

	msg.version = ELE_VERSION;
	msg.tag = ELE_CMD_TAG;
	msg.size = 2;
	msg.command = ELE_VERIFY_IMAGE_REQ;
	msg.data[0] = 1 << img_id;

	ret = misc_call(dev, false, &msg, size, &msg, size);
	if (ret)
		printf("Error: %s: ret %d, img_id %u, response 0x%x\n",
		       __func__, ret, img_id, msg.data[0]);

	if (response)
		*response = msg.data[0];

	return ret;
}

int ele_forward_lifecycle(u16 life_cycle, u32 *response)
{
	struct udevice *dev = gd->arch.ele_dev;
	int size = sizeof(struct ele_msg);
	struct ele_msg msg;
	int ret;

	if (!dev) {
		printf("ele dev is not initialized\n");
		return -ENODEV;
	}

	msg.version = ELE_VERSION;
	msg.tag = ELE_CMD_TAG;
	msg.size = 2;
	msg.command = ELE_FWD_LIFECYCLE_UP_REQ;
	msg.data[0] = life_cycle;

	ret = misc_call(dev, false, &msg, size, &msg, size);
	if (ret)
		printf("Error: %s: ret %d, life_cycle 0x%x, response 0x%x\n",
		       __func__, ret, life_cycle, msg.data[0]);

	if (response)
		*response = msg.data[0];

	return ret;
}

int ele_read_common_fuse(u16 fuse_id, u32 *fuse_words, u32 fuse_num, u32 *response)
{
	struct udevice *dev = gd->arch.ele_dev;
	int size = sizeof(struct ele_msg);
	struct ele_msg msg;
	int ret;

	if (!dev) {
		printf("ele dev is not initialized\n");
		return -ENODEV;
	}

	if (!fuse_words) {
		printf("Invalid parameters for fuse read\n");
		return -EINVAL;
	}

	if (is_imx8ulp() && ((fuse_id != 1 && fuse_num != 1) || (fuse_id == 1 && fuse_num != 4))) {
		printf("Invalid fuse number parameter\n");
		return -EINVAL;
	}

	msg.version = ELE_VERSION;
	msg.tag = ELE_CMD_TAG;
	msg.size = 2;
	msg.command = ELE_READ_FUSE_REQ;
	msg.data[0] = fuse_id;

	ret = misc_call(dev, false, &msg, size, &msg, size);
	if (ret)
		printf("Error: %s: ret %d, fuse_id 0x%x, response 0x%x\n",
		       __func__, ret, fuse_id, msg.data[0]);

	if (response)
		*response = msg.data[0];

	fuse_words[0] = msg.data[1];
	if (fuse_id == 1 && is_imx8ulp()) {
		/* OTP_UNIQ_ID */
		fuse_words[1] = msg.data[2];
		fuse_words[2] = msg.data[3];
		fuse_words[3] = msg.data[4];
	}

	return ret;
}

int ele_write_fuse(u16 fuse_id, u32 fuse_val, bool lock, u32 *response)
{
	struct udevice *dev = gd->arch.ele_dev;
	int size = sizeof(struct ele_msg);
	struct ele_msg msg;
	int ret;

	if (!dev) {
		printf("ele dev is not initialized\n");
		return -ENODEV;
	}

	msg.version = ELE_VERSION;
	msg.tag = ELE_CMD_TAG;
	msg.size = 3;
	msg.command = ELE_WRITE_FUSE_REQ;
	msg.data[0] = (32 << 16) | (fuse_id << 5);
	if (lock)
		msg.data[0] |= (1 << 31);

	msg.data[1] = fuse_val;

	ret = misc_call(dev, false, &msg, size, &msg, size);
	if (ret)
		printf("Error: %s: ret %d, fuse_id 0x%x, response 0x%x\n",
		       __func__, ret, fuse_id, msg.data[0]);

	if (response)
		*response = msg.data[0];

	return ret;
}

int ele_write_shadow_fuse(u32 fuse_id, u32 fuse_val, u32 *response)
{
	struct udevice *dev = gd->arch.ele_dev;
	int size = sizeof(struct ele_msg);
	struct ele_msg msg;
	int ret;

	if (!dev) {
		printf("ele dev is not initialized\n");
		return -ENODEV;
	}

	msg.version = ELE_VERSION;
	msg.tag = ELE_CMD_TAG;
	msg.size = 3;
	msg.command = ELE_WRITE_SHADOW_REQ;
	msg.data[0] = fuse_id;
	msg.data[1] = fuse_val;

	ret = misc_call(dev, false, &msg, size, &msg, size);
	if (ret)
		printf("Error: %s: ret %d, fuse_id 0x%x, response 0x%x\n",
		       __func__, ret, fuse_id, msg.data[0]);

	if (response)
		*response = msg.data[0];

	return ret;
}

int ele_read_shadow_fuse(u32 fuse_id, u32 *fuse_val, u32 *response)
{
	struct udevice *dev = gd->arch.ele_dev;
	int size = sizeof(struct ele_msg);
	struct ele_msg msg = {};
	int ret;

	if (!dev) {
		printf("ele dev is not initialized\n");
		return -ENODEV;
	}

	if (!fuse_val) {
		printf("Invalid parameters for shadow read\n");
		return -EINVAL;
	}

	msg.version = ELE_VERSION;
	msg.tag = ELE_CMD_TAG;
	msg.size = 2;
	msg.command = ELE_READ_SHADOW_REQ;
	msg.data[0] = fuse_id;

	ret = misc_call(dev, false, &msg, size, &msg, size);
	if (ret)
		printf("Error: %s: ret %d, fuse_id 0x%x, response 0x%x\n",
		       __func__, ret, fuse_id, msg.data[0]);

	if (response)
		*response = msg.data[0];

	*fuse_val = msg.data[1];

	return ret;
}

int ele_release_caam(u32 core_did, u32 *response)
{
	struct udevice *dev = gd->arch.ele_dev;
	int size = sizeof(struct ele_msg);
	struct ele_msg msg;
	int ret;

	if (!dev) {
		printf("ele dev is not initialized\n");
		return -ENODEV;
	}

	msg.version = ELE_VERSION;
	msg.tag = ELE_CMD_TAG;
	msg.size = 2;
	msg.command = ELE_RELEASE_CAAM_REQ;
	msg.data[0] = core_did;

	ret = misc_call(dev, false, &msg, size, &msg, size);
	if (ret)
		printf("Error: %s: ret %d, response 0x%x\n",
		       __func__, ret, msg.data[0]);

	if (response)
		*response = msg.data[0];

	return ret;
}

int ele_get_fw_version(u32 *fw_version, u32 *sha1, u32 *response)
{
	struct udevice *dev = gd->arch.ele_dev;
	int size = sizeof(struct ele_msg);
	struct ele_msg msg;
	int ret;

	if (!dev) {
		printf("ele dev is not initialized\n");
		return -ENODEV;
	}

	if (!fw_version) {
		printf("Invalid parameters for f/w version read\n");
		return -EINVAL;
	}

	if (!sha1) {
		printf("Invalid parameters for commit sha1\n");
		return -EINVAL;
	}

	msg.version = ELE_VERSION;
	msg.tag = ELE_CMD_TAG;
	msg.size = 1;
	msg.command = ELE_GET_FW_VERSION_REQ;

	ret = misc_call(dev, false, &msg, size, &msg, size);
	if (ret)
		printf("Error: %s: ret %d, response 0x%x\n",
		       __func__, ret, msg.data[0]);

	if (response)
		*response = msg.data[0];

	*fw_version = msg.data[1];
	*sha1 = msg.data[2];

	return ret;
}

int ele_dump_buffer(u32 *buffer, u32 buffer_length)
{
	struct udevice *dev = gd->arch.ele_dev;
	int size = sizeof(struct ele_msg);
	struct ele_msg msg;
	int ret, i = 0;

	if (!dev) {
		printf("ele dev is not initialized\n");
		return -ENODEV;
	}

	msg.version = ELE_VERSION;
	msg.tag = ELE_CMD_TAG;
	msg.size = 1;
	msg.command = ELE_DUMP_DEBUG_BUFFER_REQ;

	ret = misc_call(dev, false, &msg, size, &msg, size);
	if (ret) {
		printf("Error: %s: ret %d, response 0x%x\n",
		       __func__, ret, msg.data[0]);

		return ret;
	}

	if (buffer) {
		buffer[i++] = *(u32 *)&msg; /* Need dump the response header */
		for (; i < buffer_length && i < msg.size; i++)
			buffer[i] = msg.data[i - 1];
	}

	return i;
}

int ele_get_info(struct ele_get_info_data *info, u32 *response)
{
	struct udevice *dev = gd->arch.ele_dev;
	int size = sizeof(struct ele_msg);
	struct ele_msg msg;
	int ret;

	if (!dev) {
		printf("ele dev is not initialized\n");
		return -ENODEV;
	}

	msg.version = ELE_VERSION;
	msg.tag = ELE_CMD_TAG;
	msg.size = 4;
	msg.command = ELE_GET_INFO_REQ;
	msg.data[0] = upper_32_bits((ulong)info);
	msg.data[1] = lower_32_bits((ulong)info);
	msg.data[2] = sizeof(struct ele_get_info_data);

	ret = misc_call(dev, false, &msg, size, &msg, size);
	if (ret)
		printf("Error: %s: ret %d, response 0x%x\n",
		       __func__, ret, msg.data[0]);

	if (response)
		*response = msg.data[0];

	return ret;
}

int ele_get_fw_status(u32 *status, u32 *response)
{
	struct udevice *dev = gd->arch.ele_dev;
	int size = sizeof(struct ele_msg);
	struct ele_msg msg;
	int ret;

	if (!dev) {
		printf("ele dev is not initialized\n");
		return -ENODEV;
	}

	msg.version = ELE_VERSION;
	msg.tag = ELE_CMD_TAG;
	msg.size = 1;
	msg.command = ELE_GET_FW_STATUS_REQ;

	ret = misc_call(dev, false, &msg, size, &msg, size);
	if (ret)
		printf("Error: %s: ret %d, response 0x%x\n",
		       __func__, ret, msg.data[0]);

	if (response)
		*response = msg.data[0];

	*status = msg.data[1] & 0xF;

	return ret;
}

int ele_release_m33_trout(void)
{
	struct udevice *dev = gd->arch.ele_dev;
	int size = sizeof(struct ele_msg);
	struct ele_msg msg;
	int ret;

	if (!dev) {
		printf("ele dev is not initialized\n");
		return -ENODEV;
	}

	msg.version = ELE_VERSION;
	msg.tag = ELE_CMD_TAG;
	msg.size = 1;
	msg.command = ELE_ENABLE_RTC_REQ;

	ret = misc_call(dev, false, &msg, size, &msg, size);
	if (ret)
		printf("Error: %s: ret %d, response 0x%x\n",
		       __func__, ret, msg.data[0]);

	return ret;
}

int ele_get_events(u32 *events, u32 *events_cnt, u32 *response)
{
	struct udevice *dev = gd->arch.ele_dev;
	int size = sizeof(struct ele_msg);
	struct ele_msg msg;
	int ret, i = 0;
	u32 actual_events;

	if (!dev) {
		printf("ele dev is not initialized\n");
		return -ENODEV;
	}

	if (!events || !events_cnt || *events_cnt == 0) {
		printf("Invalid parameters for %s\n", __func__);
		return -EINVAL;
	}

	msg.version = ELE_VERSION;
	msg.tag = ELE_CMD_TAG;
	msg.size = 1;
	msg.command = ELE_GET_EVENTS_REQ;

	ret = misc_call(dev, false, &msg, size, &msg, size);
	if (ret)
		printf("Error: %s: ret %d, response 0x%x\n",
		       __func__, ret, msg.data[0]);

	if (response)
		*response = msg.data[0];

	if (!ret) {
		actual_events = msg.data[1] & 0xffff;
		if (*events_cnt < actual_events)
			actual_events = *events_cnt;

		for (; i < actual_events; i++)
			events[i] = msg.data[i + 2];

		*events_cnt = actual_events;
	}

	return ret;
}

int ele_start_rng(void)
{
	struct udevice *dev = gd->arch.ele_dev;
	int size = sizeof(struct ele_msg);
	struct ele_msg msg;
	int ret;

	if (!dev) {
		printf("ele dev is not initialized\n");
		return -ENODEV;
	}

	msg.version = ELE_VERSION;
	msg.tag = ELE_CMD_TAG;
	msg.size = 1;
	msg.command = ELE_START_RNG;

	ret = misc_call(dev, false, &msg, size, &msg, size);
	if (ret)
		printf("Error: %s: ret %d, response 0x%x\n",
		       __func__, ret, msg.data[0]);

	return ret;
}

int ele_derive_huk(u8 *key, size_t key_size, u8 *seed, size_t seed_size)
{
	struct udevice *dev = gd->arch.ele_dev;
	struct ele_msg msg;
	int msg_size = sizeof(struct ele_msg);
	u8 *seed_aligned, *key_aligned;
	int ret, size;

	if (!dev) {
		printf("ele dev is not initialized\n");
		return -ENODEV;
	}

	if (key_size != 16 && key_size != 32) {
		printf("key size can only be 16 or 32\n");
		return -EINVAL;
	}

	if (seed_size >= (1U << 16) - 1) {
		printf("seed size is too large\n");
		return -EINVAL;
	}

	seed_aligned = memalign(ARCH_DMA_MINALIGN, seed_size);
	if (!seed_aligned) {
		printf("failed to alloc memory\n");
		return -EINVAL;
	}
	memcpy(seed_aligned, seed, seed_size);

	key_aligned = memalign(ARCH_DMA_MINALIGN, key_size);
	if (!key_aligned) {
		printf("failed to alloc memory\n");
		ret = -EINVAL;
		goto ret_seed;
	}

	size = ALIGN(seed_size, ARCH_DMA_MINALIGN);
	flush_dcache_range((ulong)seed_aligned,
			   (ulong)seed_aligned + size);

	size = ALIGN(key_size, ARCH_DMA_MINALIGN);
	invalidate_dcache_range((ulong)key_aligned,
				(ulong)key_aligned + size);

	msg.version = ELE_VERSION;
	msg.tag = ELE_CMD_TAG;
	msg.size = 7;
	msg.command = ELE_CMD_DERIVE_KEY;
	msg.data[0] = upper_32_bits((ulong)key_aligned);
	msg.data[1] = lower_32_bits((ulong)key_aligned);
	msg.data[2] = upper_32_bits((ulong)seed_aligned);
	msg.data[3] = lower_32_bits((ulong)seed_aligned);
	msg.data[4] = seed_size << 16 | key_size;
	msg.data[5] = compute_crc(&msg);

	ret = misc_call(dev, false, &msg, msg_size, &msg, msg_size);
	if (ret) {
		printf("Error: %s: ret %d, response 0x%x\n",
		       __func__, ret, msg.data[0]);
		goto ret_key;
	}

	invalidate_dcache_range((ulong)key_aligned,
				(ulong)key_aligned + size);
	memcpy(key, key_aligned, key_size);

ret_key:
	free(key_aligned);
ret_seed:
	free(seed_aligned);

	return ret;
}

int ele_commit(u16 fuse_id, u32 *response, u32 *info_type)
{
	struct udevice *dev = gd->arch.ele_dev;
	int size = sizeof(struct ele_msg);
	struct ele_msg msg;
	int ret = 0;

	if (!dev) {
		printf("ele dev is not initialized\n");
		return -ENODEV;
	}

	msg.version = ELE_VERSION;
	msg.tag = ELE_CMD_TAG;
	msg.size = 2;
	msg.command = ELE_COMMIT_REQ;
	msg.data[0] = fuse_id;

	ret = misc_call(dev, false, &msg, size, &msg, size);
	if (ret)
		printf("Error: %s: ret %d, fuse_id 0x%x, response 0x%x\n",
		       __func__, ret, fuse_id, msg.data[0]);

	if (response)
		*response = msg.data[0];

	if (info_type)
		*info_type = msg.data[1];

	return ret;
}

int ele_write_secure_fuse(ulong signed_msg_blk, u32 *response)
{
	struct udevice *dev = gd->arch.ele_dev;
	int size = sizeof(struct ele_msg);
	struct ele_msg msg;
	int ret;

	if (!dev) {
		printf("ele dev is not initialized\n");
		return -ENODEV;
	}

	msg.version = ELE_VERSION;
	msg.tag = ELE_CMD_TAG;
	msg.size = 3;
	msg.command = ELE_WRITE_SECURE_FUSE_REQ;

	msg.data[0] = upper_32_bits(signed_msg_blk);
	msg.data[1] = lower_32_bits(signed_msg_blk);

	ret = misc_call(dev, false, &msg, size, &msg, size);
	if (ret)
		printf("Error: %s: ret %d, response 0x%x, failed fuse row index %u\n",
		       __func__, ret, msg.data[0], msg.data[1]);

	if (response)
		*response = msg.data[0];

	return ret;
}

int ele_return_lifecycle_update(ulong signed_msg_blk, u32 *response)
{
	struct udevice *dev = gd->arch.ele_dev;
	int size = sizeof(struct ele_msg);
	struct ele_msg msg;
	int ret;

	if (!dev) {
		printf("ele dev is not initialized\n");
		return -ENODEV;
	}

	msg.version = ELE_VERSION;
	msg.tag = ELE_CMD_TAG;
	msg.size = 3;
	msg.command = ELE_RET_LIFECYCLE_UP_REQ;

	msg.data[0] = upper_32_bits(signed_msg_blk);
	msg.data[1] = lower_32_bits(signed_msg_blk);

	ret = misc_call(dev, false, &msg, size, &msg, size);
	if (ret)
		printf("Error: %s: ret %d, response 0x%x, failed fuse row index %u\n",
		       __func__, ret, msg.data[0], msg.data[1]);

	if (response)
		*response = msg.data[0];

	return ret;
}

int ele_generate_dek_blob(u32 key_id, u32 src_paddr, u32 dst_paddr, u32 max_output_size)
{
	struct udevice *dev = gd->arch.ele_dev;
	int size = sizeof(struct ele_msg);
	struct ele_msg msg;
	int ret;

	if (!dev) {
		printf("ele dev is not initialized\n");
		return -ENODEV;
	}

	msg.version = ELE_VERSION;
	msg.tag = ELE_CMD_TAG;
	msg.size = 8;
	msg.command = ELE_GENERATE_DEK_BLOB;
	msg.data[0] = key_id;
	msg.data[1] = 0x0;
	msg.data[2] = src_paddr;
	msg.data[3] = 0x0;
	msg.data[4] = dst_paddr;
	msg.data[5] = max_output_size;
	msg.data[6] = compute_crc(&msg);

	ret = misc_call(dev, false, &msg, size, &msg, size);
	if (ret)
		printf("Error: %s: ret 0x%x, response 0x%x\n",
		       __func__, ret, msg.data[0]);

	return ret;
}

int ele_volt_change_start_req(void)
{
	struct udevice *dev = gd->arch.ele_dev;
	int size = sizeof(struct ele_msg);
	struct ele_msg msg = {};
	int ret;

	if (!dev) {
		printf("ele dev is not initialized\n");
		return -ENODEV;
	}

	msg.version = ELE_VERSION;
	msg.tag = ELE_CMD_TAG;
	msg.size = 1;
	msg.command = ELE_VOLT_CHANGE_START_REQ;

	ret = misc_call(dev, false, &msg, size, &msg, size);
	if (ret)
		printf("Error: %s: ret %d, response 0x%x\n",
		       __func__, ret, msg.data[0]);

	return ret;
}

int ele_volt_change_finish_req(void)
{
	struct udevice *dev = gd->arch.ele_dev;
	int size = sizeof(struct ele_msg);
	struct ele_msg msg = {};
	int ret;

	if (!dev) {
		printf("ele dev is not initialized\n");
		return -ENODEV;
	}

	msg.version = ELE_VERSION;
	msg.tag = ELE_CMD_TAG;
	msg.size = 1;
	msg.command = ELE_VOLT_CHANGE_FINISH_REQ;

	ret = misc_call(dev, false, &msg, size, &msg, size);
	if (ret)
		printf("Error: %s: ret %d, response 0x%x\n",
		       __func__, ret, msg.data[0]);

	return ret;
}

/* --- edge-tee: expose ELE device info (dev_getinfo) as a U-Boot command --- */
static int edge_ele_dev(void)
{
	struct udevice *d;
	if (gd->arch.ele_dev)
		return 0;
	return uclass_get_device_by_driver(UCLASS_MISC, DM_DRIVER_GET(imx8ulp_mu), &d);
}

static int do_ele_info(struct cmd_tbl *cmdtp, int flag, int argc,
		       char *const argv[])
{
	if (edge_ele_dev())
		return CMD_RET_FAILURE;
	ulong s, e;
	u32 resp = 0;
	int ret, i;

	struct ele_get_info_data * info =
		(struct ele_get_info_data *)(CONFIG_TEXT_BASE + SZ_2M - sizeof(*info));
	s = (ulong)info; e = s + roundup(sizeof(*info), ARCH_DMA_MINALIGN);
	memset(info, 0, sizeof(*info));
	flush_dcache_range(s, e);

	ret = ele_get_info(info, &resp);
	if (ret) {
		printf("ele_get_info failed: ret %d resp 0x%08x\n", ret, resp);
		return CMD_RET_FAILURE;
	}
	invalidate_dcache_range(s, e);

	printf("hdr        0x%08x\n", info->hdr);
	printf("soc        0x%08x\n", info->soc);
	printf("lc         0x%08x\n", info->lc);
	printf("state      0x%08x\n", info->state);
	printf("uid        ");
	for (i = 0; i < 4; i++)
		printf("%08x", info->uid[i]);
	printf("\nsha_rom    ");
	for (i = 0; i < 8; i++)
		printf("%08x", info->sha256_rom_patch[i]);
	printf("\nsha_fw     ");
	for (i = 0; i < 8; i++)
		printf("%08x", info->sha_fw[i]);
	printf("\noem_srkh   ");
	for (i = 0; i < 16; i++)
		printf("%08x", info->oem_srkh[i]);
	printf("\n");
	return CMD_RET_SUCCESS;
}

U_BOOT_CMD(ele_info, 1, 1, do_ele_info,
	   "dump ELE device info (soc/lc/uid/sha_rom_patch/sha_fw/oem_srkh)",
	   ""
);

/* --- edge-tee: ELE device attestation (ELE_ATTEST_REQ 0xDB) ---
 * Wire format from nxp-imx/imx-secure-enclave src/common/sab_msg/include/sab_dev_attest.h:
 *   cmd  = hdr, rsp_data_addr_hi, rsp_data_addr_lo, {u16 buf_sz, u16 rsv}, nounce, crc
 *   data = struct dev_info (92) + u32 nounce + u8 signature[96] = 192 bytes
 */
#define EDGE_ATTEST_SIGN_SIZE	96
#define EDGE_ATTEST_DEVINFO_SZ	92
#define EDGE_ATTEST_ADDN_SZ	68
#define EDGE_ATTEST_NONCE_SZ	16
#define EDGE_ATTEST_BUF_SZ	(EDGE_ATTEST_DEVINFO_SZ + EDGE_ATTEST_ADDN_SZ + EDGE_ATTEST_NONCE_SZ + EDGE_ATTEST_SIGN_SIZE)

static int do_ele_attest(struct cmd_tbl *cmdtp, int flag, int argc,
			 char *const argv[])
{
	struct udevice *dev;
	int msg_size = sizeof(struct ele_msg);
	struct ele_msg msg;
	ulong alloc_sz, s, e;
	u32 nonce;
	u8 *buf;
	int ret, i;

	if (edge_ele_dev())
		return CMD_RET_FAILURE;
	dev = gd->arch.ele_dev;
	if (argc < 2)
		return CMD_RET_USAGE;
	{	/* 16-byte v2 nonce, big-endian from the hex arg, zero-padded */
		u8 nb[EDGE_ATTEST_NONCE_SZ] = {0};
		const char *a = argv[1];
		int nl = strlen(a), k;
		for (k = 0; k < nl && k < 2 * EDGE_ATTEST_NONCE_SZ; k++) {
			char c = a[nl - 1 - k];
			u8 v = (c >= '0' && c <= '9') ? c - '0' :
			       (c >= 'a' && c <= 'f') ? c - 'a' + 10 :
			       (c >= 'A' && c <= 'F') ? c - 'A' + 10 : 0;
			nb[EDGE_ATTEST_NONCE_SZ - 1 - k / 2] |= v << (4 * (k & 1));
		}
		memcpy(&msg.data[3], nb, EDGE_ATTEST_NONCE_SZ);
		nonce = msg.data[3];
	}

	if (!dev) {
		printf("ele dev is not initialized\n");
		return -ENODEV;
	}

	alloc_sz = roundup(EDGE_ATTEST_BUF_SZ, ARCH_DMA_MINALIGN);
	buf = (u8 *)(ulong)(CONFIG_TEXT_BASE + SZ_1M);	/* ELE can't reach full DDR */
	memset(buf, 0, alloc_sz);
	s = (ulong)buf;
	e = s + alloc_sz;
	flush_dcache_range(s, e);

	/* dev_attest v2: hdr, addr_hi, addr_lo, {u16 buf_sz|u16 rsv},
	 * 16-byte nounce (4 words), crc=0 -> 9 words total. i.MX93 ELE
	 * reports attest_api_version 2 in get_info word2. */
	msg.version = ELE_VERSION;
	msg.tag     = ELE_CMD_TAG;
	msg.size    = 9;
	msg.command = ELE_ATTEST_REQ;
	msg.data[0] = upper_32_bits((ulong)buf);
	msg.data[1] = lower_32_bits((ulong)buf);
	msg.data[2] = EDGE_ATTEST_BUF_SZ;	/* u16 buf_sz, u16 reserved=0 */
	/* data[3..6] = nonce (set above) */
	msg.data[7] = compute_crc(&msg);	/* word8 = crc; our MU driver does not fill it */

	ret = misc_call(dev, false, &msg, msg_size, &msg, msg_size);
	if (ret) {
		printf("ele_attest failed: ret %d, response 0x%08x\n",
		       ret, msg.data[0]);
		return CMD_RET_FAILURE;
	}
	invalidate_dcache_range(s, e);

	printf("nonce 0x%08x  response 0x%08x\n", nonce, msg.data[0]);
	printf("ELE_ATTEST blob (%d bytes):\n", EDGE_ATTEST_BUF_SZ);
	for (i = 0; i < EDGE_ATTEST_BUF_SZ; i++) {
		printf("%02x", buf[i]);
		if ((i & 31) == 31)
			printf("\n");
	}
	printf("\n");
	return CMD_RET_SUCCESS;
}

U_BOOT_CMD(ele_attest, 2, 1, do_ele_attest,
	   "ELE device attestation - signed dev_info + nonce + P-384 signature",
	   "<nonce_hex>\n"
	   "    e.g. ele_attest deadbeef\n"
);
