#include <linux/fs.h>
#include <linux/init.h>
#include <linux/module.h>
#include <linux/pagemap.h>
#include <linux/printk.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/uio.h>
#include <asm/unaligned.h>
#include "http.h"

#define MODULE_NAME "vtfs"
#define VTFS_MAGIC 0x56544653
#define VTFS_ROOT_INO 1000

static char *server_ip;
module_param(server_ip, charp, 0444);
MODULE_PARM_DESC(server_ip, "IPv4 address of the SQLite file server");
static ushort server_port = 8080;
module_param(server_port, ushort, 0444);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("secs-dev");
MODULE_DESCRIPTION("A simple FS kernel module");

#define LOG(fmt, ...) pr_info("[" MODULE_NAME "]: " fmt, ##__VA_ARGS__)

static ssize_t vtfs_read(struct file *file, char __user *buffer,
                         size_t len, loff_t *offset) {
  struct kiocb io;
  struct iov_iter dest;
  ssize_t result;

  init_sync_kiocb(&io, file);
  io.ki_pos = *offset;
  iov_iter_ubuf(&dest, ITER_DEST, buffer, len);
  result = generic_file_read_iter(&io, &dest);
  if (result > 0)
    *offset = io.ki_pos;
  return result;
}

static ssize_t vtfs_write(struct file *file, const char __user *buffer,
                          size_t len, loff_t *offset) {
  struct kiocb io;
  struct iov_iter src;
  ssize_t result;

  init_sync_kiocb(&io, file);
  io.ki_pos = *offset;
  iov_iter_ubuf(&src, ITER_SOURCE, (void __user *)buffer, len);
  result = generic_file_write_iter(&io, &src);
  if (result > 0)
    *offset = io.ki_pos;
  return result;
}

static const struct file_operations vtfs_file_ops = {
  .owner = THIS_MODULE,
  .read = vtfs_read,
  .write = vtfs_write,
  .llseek = generic_file_llseek,
};

static const struct inode_operations vtfs_file_inode_ops = {
  .setattr = simple_setattr,
  .getattr = simple_getattr,
};

static const struct inode_operations vtfs_dir_inode_ops;

static int vtfs_set_symlink(struct inode *inode, const char *target, size_t len) {
  if (!len || len >= PAGE_SIZE)
    return -ENAMETOOLONG;
  inode->i_op = &page_symlink_inode_operations;
  inode->i_mapping->a_ops = &ram_aops;
  mapping_set_unevictable(inode->i_mapping);
  inode_nohighmem(inode);
  return page_symlink(inode, target, len + 1);
}

static struct inode *vtfs_new_inode(struct super_block *sb, struct inode *parent,
                                    umode_t mode) {
  struct inode *inode = new_inode(sb);

  if (!inode)
    return NULL;
  inode_init_owner(&nop_mnt_idmap, inode, parent, mode);
  inode->i_ino = parent ? iunique(sb, VTFS_ROOT_INO) : VTFS_ROOT_INO;
  simple_inode_init_ts(inode);
  if (S_ISDIR(mode)) {
    inode->i_op = &vtfs_dir_inode_ops;
    inode->i_fop = &simple_dir_operations;
    set_nlink(inode, 2);
  } else if (S_ISREG(mode)) {
    inode->i_op = &vtfs_file_inode_ops;
    inode->i_fop = &vtfs_file_ops;
    inode->i_mapping->a_ops = &ram_aops;
    mapping_set_gfp_mask(inode->i_mapping, GFP_HIGHUSER);
    mapping_set_unevictable(inode->i_mapping);
  }
  insert_inode_hash(inode);
  return inode;
}

static int vtfs_add_entry(struct inode *parent, struct dentry *child,
                          umode_t mode, const char *target) {
  struct inode *inode = vtfs_new_inode(parent->i_sb, parent, mode);

  if (!inode)
    return -ENOMEM;
  if (target) {
    int ret = vtfs_set_symlink(inode, target, strlen(target));
    if (ret) {
      clear_nlink(inode);
      iput(inode);
      return ret;
    }
  }
  d_instantiate(child, inode);
  dget(child); /* The pinned dentry stores the name for this mount. */
  if (S_ISDIR(mode))
    inc_nlink(parent);
  inode_set_mtime_to_ts(parent, inode_set_ctime_current(parent));
  return 0;
}

static int vtfs_create(struct mnt_idmap *idmap, struct inode *parent,
                       struct dentry *child, umode_t mode, bool excl) {
  return vtfs_add_entry(parent, child, S_IFREG | mode, NULL);
}

static int vtfs_mkdir(struct mnt_idmap *idmap, struct inode *parent,
                      struct dentry *child, umode_t mode) {
  return vtfs_add_entry(parent, child, S_IFDIR | mode, NULL);
}

static int vtfs_symlink(struct mnt_idmap *idmap, struct inode *parent,
                        struct dentry *child, const char *target) {
  return vtfs_add_entry(parent, child, S_IFLNK | 0777, target);
}

static const struct inode_operations vtfs_dir_inode_ops = {
  .lookup = simple_lookup,
  .create = vtfs_create,
  .link = simple_link,
  .symlink = vtfs_symlink,
  .rename = simple_rename,
  .unlink = simple_unlink,
  .mkdir = vtfs_mkdir,
  .rmdir = simple_rmdir,
};

static const struct super_operations vtfs_super_ops = {
  .statfs = simple_statfs,
};

static int remote_request(struct inode *inode, const char *op, const void *payload,
                          size_t len, unsigned char **reply, size_t *reply_len) {
  char path[64];

  snprintf(path, sizeof(path), "/api/file/%lu/%s", inode->i_ino, op);
  return vtfs_request(server_ip, server_port, path, payload, len, reply, reply_len);
}

static ssize_t remote_read(struct file *file, char __user *buffer, size_t len,
                           loff_t *offset) {
  u8 request[12], *reply;
  size_t done = 0, received;
  int ret = 0;

  while (done < len) {
    size_t chunk = min_t(size_t, len - done, VTFS_IO_CHUNK);
    size_t copied;

    put_unaligned_le64(*offset, request);
    put_unaligned_le32(chunk, request + 8);
    ret = remote_request(file_inode(file), "read", request, sizeof(request),
                         &reply, &received);
    if (ret)
      break;
    if (received > chunk) {
      kvfree(reply);
      ret = -EPROTO;
      break;
    }
    copied = received - copy_to_user(buffer + done, reply, received);
    kvfree(reply);
    *offset += copied;
    done += copied;
    if (copied != received) {
      ret = -EFAULT;
      break;
    }
    if (received < chunk)
      break;
  }
  if (done)
    file_accessed(file);
  return done ? (ssize_t)done : ret;
}

/* A mutation returns its end offset and the committed file size. */
static int remote_update(struct inode *inode, const char *op, u8 *payload,
                         size_t len, loff_t *end) {
  u8 *reply;
  size_t received;
  int ret = remote_request(inode, op, payload, len, &reply, &received);

  if (ret)
    return ret;
  if (received != 16 || get_unaligned_le64(reply + 8) > inode->i_sb->s_maxbytes ||
      get_unaligned_le64(reply) > get_unaligned_le64(reply + 8)) {
    ret = -EPROTO;
  } else {
    *end = get_unaligned_le64(reply);
    i_size_write(inode, get_unaligned_le64(reply + 8));
    inode_set_mtime_to_ts(inode, inode_set_ctime_current(inode));
  }
  kvfree(reply);
  return ret;
}

static ssize_t remote_write(struct file *file, const char __user *buffer,
                            size_t len, loff_t *offset) {
  struct inode *inode = file_inode(file);
  struct kiocb io;
  struct iov_iter src;
  u8 *payload;
  size_t done = 0;
  ssize_t ret;

  init_sync_kiocb(&io, file);
  io.ki_pos = *offset;
  iov_iter_ubuf(&src, ITER_SOURCE, (void __user *)buffer, len);
  inode_lock(inode);
  ret = generic_write_checks(&io, &src);
  if (ret <= 0)
    goto out;
  len = ret;
  payload = kvmalloc(8 + min_t(size_t, len, VTFS_IO_CHUNK), GFP_KERNEL);
  if (!payload) {
    ret = -ENOMEM;
    goto out;
  }
  while (done < len) {
    size_t chunk = min_t(size_t, len - done, VTFS_IO_CHUNK);
    size_t copied = chunk - copy_from_user(payload + 8, buffer + done, chunk);

    if (!copied) {
      ret = -EFAULT;
      break;
    }
    put_unaligned_le64(io.ki_pos, payload);
    ret = remote_update(inode, io.ki_flags & IOCB_APPEND ? "append" : "write",
                        payload, 8 + copied, &io.ki_pos);
    if (ret)
      break;
    *offset = io.ki_pos;
    done += copied;
    if (copied < chunk)
      break;
  }
  kvfree(payload);
out:
  inode_unlock(inode);
  return done ? (ssize_t)done : ret;
}

static int remote_setattr(struct mnt_idmap *idmap, struct dentry *dentry,
                          struct iattr *attr) {
  struct inode *inode = d_inode(dentry);
  loff_t end;
  u8 request[8];
  int ret = setattr_prepare(idmap, dentry, attr);

  if (ret)
    return ret;
  if (attr->ia_valid & ATTR_SIZE) {
    put_unaligned_le64(attr->ia_size, request);
    ret = remote_update(inode, "truncate", request, sizeof(request), &end);
    if (ret)
      return ret;
  }
  setattr_copy(idmap, inode, attr);
  return 0;
}

static const struct inode_operations vtfs_remote_inode_ops = {
  .setattr = remote_setattr,
};

static int dir_request(struct inode *parent, const char *op, const void *payload,
                       size_t size, u8 **reply, size_t *len) {
  char path[64];

  snprintf(path, sizeof(path), "/api/dir/%lu/%s", parent->i_ino, op);
  return vtfs_request(server_ip, server_port, path, payload, size, reply, len);
}

static int remote_open(struct inode *inode, struct file *file) {
  u8 *token;
  size_t len;
  int ret;

  file->private_data = kmalloc(16, GFP_KERNEL);
  if (!file->private_data)
    return -ENOMEM;
  ret = dir_request(inode, "open", "", 0, &token, &len);
  if (ret) {
    kfree(file->private_data);
    return ret;
  }
  if (len == 16)
    memcpy(file->private_data, token, len);
  else {
    kfree(file->private_data);
    ret = -EPROTO;
  }
  kvfree(token);
  return ret;
}

static int remote_release(struct inode *inode, struct file *file) {
  u8 *reply;
  size_t len;
  int ret = dir_request(inode, "close", file->private_data, 16, &reply, &len);

  if (!ret)
    kvfree(reply);
  kfree(file->private_data);
  return ret;
}

static const struct file_operations vtfs_remote_file_ops = {
  .owner = THIS_MODULE,
  .open = remote_open,
  .release = remote_release,
  .read = remote_read,
  .write = remote_write,
  .llseek = generic_file_llseek,
  .fsync = noop_fsync,
};

static const struct inode_operations remote_dir_ops;
static const struct file_operations remote_dir_file_ops;

static struct inode *remote_inode(struct inode *parent, const u8 *record, size_t len) {
  struct inode *inode;
  u64 ino, size;
  umode_t mode;

  if (len < 32)
    return ERR_PTR(-EPROTO);
  ino = get_unaligned_le64(record);
  size = get_unaligned_le64(record + 8);
  mode = get_unaligned_le32(record + 16);
  if (ino <= VTFS_ROOT_INO || ino > ULONG_MAX || size > parent->i_sb->s_maxbytes ||
      !(S_ISREG(mode) || S_ISDIR(mode) || S_ISLNK(mode)))
    return ERR_PTR(-EPROTO);
  if (S_ISLNK(mode)) {
    if (!size || size >= PAGE_SIZE || len != 33 + size ||
        record[len - 1] || memchr(record + 32, 0, size))
      return ERR_PTR(-EPROTO);
  } else if (len != 32) {
    return ERR_PTR(-EPROTO);
  }
  inode = iget_locked(parent->i_sb, ino);
  if (!inode)
    return ERR_PTR(-ENOMEM);
  if (inode->i_state & I_NEW) {
    inode->i_mode = mode;
    i_uid_write(inode, get_unaligned_le32(record + 20));
    i_gid_write(inode, get_unaligned_le32(record + 24));
    set_nlink(inode, get_unaligned_le32(record + 28));
    if (S_ISLNK(mode)) {
      int ret = vtfs_set_symlink(inode, record + 32, size);
      if (ret) {
        iget_failed(inode);
        return ERR_PTR(ret);
      }
    } else {
      inode->i_op = S_ISDIR(mode) ? &remote_dir_ops : &vtfs_remote_inode_ops;
      inode->i_fop = S_ISDIR(mode) ? &remote_dir_file_ops : &vtfs_remote_file_ops;
    }
    i_size_write(inode, size);
    simple_inode_init_ts(inode);
    unlock_new_inode(inode);
  }
  return inode;
}

static struct dentry *remote_lookup(struct inode *parent, struct dentry *child,
                                    unsigned int flags) {
  u8 *reply;
  size_t len;
  struct inode *inode = NULL;
  int ret;

  if (child->d_name.len > NAME_MAX)
    return ERR_PTR(-ENAMETOOLONG);
  ret = dir_request(parent, "lookup", child->d_name.name, child->d_name.len,
                    &reply, &len);
  if (!ret) {
    inode = remote_inode(parent, reply, len);
    kvfree(reply);
  } else if (ret != -ENOENT) {
    return ERR_PTR(ret);
  }
  if (IS_ERR(inode))
    return ERR_CAST(inode);
  return d_splice_alias(inode, child);
}

static int remote_add(struct inode *parent, struct dentry *child, umode_t mode,
                      const char *target) {
  u8 *request, *reply;
  size_t name_end = 12 + child->d_name.len;
  size_t request_len = name_end;
  const char *op = S_ISDIR(mode) ? "mkdir" : "create";
  struct inode *inode;
  size_t len;
  int ret;

  if (child->d_name.len > NAME_MAX)
    return -ENAMETOOLONG;
  if (target) {
    size_t target_len = strlen(target);
    if (!target_len || target_len >= PATH_MAX)
      return -ENAMETOOLONG;
    request_len += 1 + target_len;
    op = "symlink";
  }
  request = kmalloc(request_len, GFP_KERNEL);
  if (!request)
    return -ENOMEM;
  put_unaligned_le32(mode, request);
  put_unaligned_le32(from_kuid(&init_user_ns, current_fsuid()), request + 4);
  put_unaligned_le32(parent->i_mode & S_ISGID ? i_gid_read(parent) :
                     from_kgid(&init_user_ns, current_fsgid()), request + 8);
  memcpy(request + 12, child->d_name.name, child->d_name.len);
  if (target) {
    request[name_end] = 0;
    memcpy(request + name_end + 1, target, request_len - name_end - 1);
  }
  ret = dir_request(parent, op, request, request_len, &reply, &len);
  kfree(request);
  if (ret)
    return ret;
  inode = remote_inode(parent, reply, len);
  kvfree(reply);
  if (IS_ERR(inode)) {
    d_drop(child);
    return PTR_ERR(inode);
  }
  d_instantiate(child, inode);
  if (S_ISDIR(mode))
    inc_nlink(parent);
  inode_set_mtime_to_ts(parent, inode_set_ctime_current(parent));
  return 0;
}

static int remote_create(struct mnt_idmap *idmap, struct inode *parent,
                         struct dentry *child, umode_t mode, bool excl) {
  return remote_add(parent, child, mode | S_IFREG, NULL);
}

static int remote_mkdir(struct mnt_idmap *idmap, struct inode *parent,
                        struct dentry *child, umode_t mode) {
  return remote_add(parent, child, mode | S_IFDIR | (parent->i_mode & S_ISGID), NULL);
}

static int remote_symlink(struct mnt_idmap *idmap, struct inode *parent,
                          struct dentry *child, const char *target) {
  return remote_add(parent, child, S_IFLNK | 0777, target);
}

static int remote_name_request(struct inode *parent, struct dentry *child,
                               struct inode *inode, const char *op,
                               u8 **reply, size_t *len) {
  u8 request[8 + NAME_MAX];

  if (child->d_name.len > NAME_MAX)
    return -ENAMETOOLONG;
  put_unaligned_le64(inode->i_ino, request);
  memcpy(request + 8, child->d_name.name, child->d_name.len);
  return dir_request(parent, op, request, 8 + child->d_name.len, reply, len);
}

static int remote_link(struct dentry *source, struct inode *parent,
                       struct dentry *child) {
  struct inode *inode = d_inode(source);
  u8 *reply;
  size_t len;
  int ret = remote_name_request(parent, child, inode, "link", &reply, &len);

  if (ret)
    return ret;
  if (len != 4 || get_unaligned_le32(reply) < 2) {
    kvfree(reply);
    return -EPROTO;
  }
  set_nlink(inode, get_unaligned_le32(reply));
  kvfree(reply);
  ihold(inode);
  d_instantiate(child, inode);
  inode_set_mtime_to_ts(parent, inode_set_ctime_to_ts(parent, inode_set_ctime_current(inode)));
  return 0;
}

static int remote_remove(struct inode *parent, struct dentry *child) {
  struct inode *inode = d_inode(child);
  bool dir = S_ISDIR(inode->i_mode);
  u8 *reply;
  size_t len;
  int ret = remote_name_request(parent, child, inode, dir ? "rmdir" : "unlink",
                                &reply, &len);
  if (ret)
    return ret;
  kvfree(reply);
  if (dir) {
    clear_nlink(inode);
    drop_nlink(parent);
  } else {
    drop_nlink(inode);
  }
  inode_set_mtime_to_ts(parent, inode_set_ctime_current(parent));
  return 0;
}

static int remote_rename(struct mnt_idmap *idmap, struct inode *old_dir,
                         struct dentry *old, struct inode *new_dir,
                         struct dentry *new, unsigned int flags) {
  struct inode *source = d_inode(old), *victim = d_inode(new);
  u8 request[30 + 2 * NAME_MAX], *reply;
  size_t len;
  int ret;

  if (flags & ~RENAME_NOREPLACE)
    return -EINVAL;
  if (old->d_name.len > NAME_MAX || new->d_name.len > NAME_MAX)
    return -ENAMETOOLONG;
  put_unaligned_le64(new_dir->i_ino, request);
  put_unaligned_le64(source->i_ino, request + 8);
  put_unaligned_le64(victim ? victim->i_ino : 0, request + 16);
  put_unaligned_le32(flags, request + 24);
  put_unaligned_le16(old->d_name.len, request + 28);
  memcpy(request + 30, old->d_name.name, old->d_name.len);
  memcpy(request + 30 + old->d_name.len, new->d_name.name, new->d_name.len);
  ret = dir_request(old_dir, "rename", request, 30 + old->d_name.len + new->d_name.len,
                    &reply, &len);
  if (ret)
    return ret;
  kvfree(reply);
  if (source == victim)
    return 0;
  if (victim) {
    if (S_ISDIR(victim->i_mode)) {
      clear_nlink(victim);
      drop_nlink(new_dir);
    } else {
      drop_nlink(victim);
    }
    inode_set_ctime_current(victim);
  }
  if (S_ISDIR(source->i_mode) && old_dir != new_dir) {
    drop_nlink(old_dir);
    inc_nlink(new_dir);
  }
  inode_set_ctime_current(source);
  inode_set_mtime_to_ts(old_dir, inode_set_ctime_current(old_dir));
  inode_set_mtime_to_ts(new_dir, inode_set_ctime_current(new_dir));
  return 0;
}

static const struct inode_operations remote_dir_ops = {
  .lookup = remote_lookup,
  .link = remote_link,
  .symlink = remote_symlink,
  .rename = remote_rename,
  .create = remote_create,
  .mkdir = remote_mkdir,
  .unlink = remote_remove,
  .rmdir = remote_remove,
};

static int remote_iterate(struct file *file, struct dir_context *ctx) {
  static const unsigned char types[] = { DT_REG, DT_DIR, DT_LNK };
  u8 cursor[8];

  if (!dir_emit_dots(file, ctx))
    return 0;
  for (;;) {
    u8 *reply;
    size_t pos = 0, len;
    int ret;

    put_unaligned_le64(ctx->pos - 2, cursor);
    ret = dir_request(file_inode(file), "list", cursor, sizeof(cursor), &reply, &len);
    if (ret)
      return ret;
    while (pos < len) {
      u8 *entry = reply + pos;
      u64 id, ino;
      u16 n;

      if (len - pos < 19)
        goto invalid;
      id = get_unaligned_le64(entry);
      ino = get_unaligned_le64(entry + 8);
      n = get_unaligned_le16(entry + 17);
      if (id <= ctx->pos - 2 || id > S64_MAX - 2 || entry[16] > 2 ||
          !n || n > NAME_MAX || n > len - pos - 19 ||
          memchr(entry + 19, '/', n) || memchr(entry + 19, 0, n))
        goto invalid;
      if (!dir_emit(ctx, entry + 19, n, ino, types[entry[16]])) {
        kvfree(reply);
        return 0;
      }
      ctx->pos = id + 2;
      pos += 19 + n;
    }
    kvfree(reply);
    if (!len)
      return 0;
    continue;
invalid:
    kvfree(reply);
    return -EPROTO;
  }
}

static const struct file_operations remote_dir_file_ops = {
  .owner = THIS_MODULE,
  .iterate_shared = remote_iterate,
  .llseek = generic_file_llseek,
};

static const struct dentry_operations remote_dentry_ops = {
  .d_delete = always_delete_dentry,
};

static int vtfs_fill_super(struct super_block *sb, void *data, int silent) {
  struct inode *root;

  sb->s_magic = VTFS_MAGIC;
  sb->s_maxbytes = MAX_LFS_FILESIZE;
  sb->s_blocksize = PAGE_SIZE;
  sb->s_blocksize_bits = PAGE_SHIFT;
  sb->s_op = &vtfs_super_ops;
  sb->s_time_gran = 1;

  root = vtfs_new_inode(sb, NULL, S_IFDIR | 0777);
  if (!root)
    return -ENOMEM;

  if (server_ip) {
    u8 *reply;
    size_t len;
    int ret = dir_request(root, "stat", "", 0, &reply, &len);

    if (!ret) {
      if (len != 32 || get_unaligned_le64(reply) != VTFS_ROOT_INO)
        ret = -EPROTO;
      else
        set_nlink(root, get_unaligned_le32(reply + 28));
      kvfree(reply);
    }
    if (ret) {
      iput(root);
      return ret;
    }
    root->i_op = &remote_dir_ops;
    root->i_fop = &remote_dir_file_ops;
    sb->s_d_op = &remote_dentry_ops;
  }
  sb->s_root = d_make_root(root);
  if (!sb->s_root)
    return -ENOMEM;
  return 0;
}

static struct dentry *vtfs_mount(struct file_system_type *type, int flags,
                                 const char *dev_name, void *data) {
  return mount_nodev(type, flags, data, vtfs_fill_super);
}

static struct file_system_type vtfs_fs_type = {
    .owner   = THIS_MODULE,
    .name    = MODULE_NAME,
    .mount   = vtfs_mount,
    .kill_sb = kill_litter_super,
};

static int __init vtfs_init(void) {
  LOG("VTFS joined the kernel\n");
  return register_filesystem(&vtfs_fs_type);
}

static void __exit vtfs_exit(void) {
  unregister_filesystem(&vtfs_fs_type);
  LOG("VTFS left the kernel\n");
}

module_init(vtfs_init);
module_exit(vtfs_exit);
