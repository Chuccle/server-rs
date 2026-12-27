use crate::generated::blorg_meta_flat as fb;
use crate::utils::cache::DirNode;
use crate::utils::meta::RawMeta;
use bytes::Bytes;
use std::sync::Arc;

const ENTRY_CAPACITY: usize = 96;

const LISTING_BYTES_PER_CHILD: usize = 64;

const LISTING_HEADER: usize = 128;

const DESCENDANT_BYTES: usize = 48;

thread_local! {
    static ENTRY_BUILDER: std::cell::RefCell<flatbuffers::FlatBufferBuilder<'static>> =
        std::cell::RefCell::new(flatbuffers::FlatBufferBuilder::with_capacity(ENTRY_CAPACITY));
}

pub fn entry(meta: &RawMeta, path: Option<&str>) -> Bytes {
    ENTRY_BUILDER.with_borrow_mut(|builder| {
        builder.reset();

        let path = path.map(|path| builder.create_string(path));
        let table = fb::DirectoryEntryMetadata::create(
            builder,
            &fb::DirectoryEntryMetadataArgs {
                size: meta.size,
                created: meta.created,
                modified: meta.modified,
                accessed: meta.accessed,
                directory: meta.is_dir,
                path,
            },
        );

        builder.finish(table, None);

        Bytes::copy_from_slice(builder.finished_data())
    })
}

pub fn listing(children: &[(Box<str>, RawMeta)]) -> Bytes {
    let mut builder = flatbuffers::FlatBufferBuilder::with_capacity(estimate(children));

    let directory = directory(
        &mut builder,
        children.iter().map(|(name, meta)| (&**name, *meta)),
        None,
    );

    builder.finish(directory, None);

    Bytes::copy_from_slice(builder.finished_data())
}

pub fn subtree(root: &DirNode, descendants: &[(u32, u32, Arc<DirNode>)]) -> Bytes {
    let capacity = descendants
        .iter()
        .map(|(_, _, node)| node.listing().len() + DESCENDANT_BYTES)
        .sum::<usize>()
        + root.listing().len();

    let mut builder = flatbuffers::FlatBufferBuilder::with_capacity(capacity);
    let mut encoded = Vec::with_capacity(descendants.len());

    for (parent, subdirectory, node) in descendants {
        let listing = directory(&mut builder, node.children(), None);

        encoded.push(fb::Descendant::create(
            &mut builder,
            &fb::DescendantArgs {
                parent: *parent,
                subdirectory: *subdirectory,
                listing: Some(listing),
            },
        ));
    }

    let descendants_vector = builder.create_vector(&encoded);
    let directory = directory(&mut builder, root.children(), Some(descendants_vector));

    builder.finish(directory, None);

    Bytes::copy_from_slice(builder.finished_data())
}

type Descendants<'fbb> = flatbuffers::WIPOffset<
    flatbuffers::Vector<'fbb, flatbuffers::ForwardsUOffset<fb::Descendant<'fbb>>>,
>;

fn directory<'fbb, 'name>(
    builder: &mut flatbuffers::FlatBufferBuilder<'fbb>,
    children: impl Iterator<Item = (&'name str, RawMeta)>,
    descendants: Option<Descendants<'fbb>>,
) -> flatbuffers::WIPOffset<fb::Directory<'fbb>> {
    let mut subdirectories = Vec::with_capacity(children.size_hint().0);
    let mut files = Vec::with_capacity(children.size_hint().0);

    // No string can be created while a table is open.
    for (name, meta) in children {
        let name_offset = builder.create_string(name);
        if meta.is_dir {
            subdirectories.push(fb::SubdirectoryMetadata::create(
                builder,
                &fb::SubdirectoryMetadataArgs {
                    name: Some(name_offset),
                    created: meta.created,
                    modified: meta.modified,
                    accessed: meta.accessed,
                },
            ));
        } else {
            files.push(fb::FileEntryMetadata::create(
                builder,
                &fb::FileEntryMetadataArgs {
                    name: Some(name_offset),
                    size: meta.size,
                    created: meta.created,
                    modified: meta.modified,
                    accessed: meta.accessed,
                },
            ));
        }
    }

    let subdirectories_vector = builder.create_vector(&subdirectories);
    let files_vector = builder.create_vector(&files);

    fb::Directory::create(
        builder,
        &fb::DirectoryArgs {
            subdirectories: Some(subdirectories_vector),
            files: Some(files_vector),
            descendants,
        },
    )
}

fn estimate(children: &[(Box<str>, RawMeta)]) -> usize {
    children
        .iter()
        .map(|(name, _)| name.len() + LISTING_BYTES_PER_CHILD)
        .sum::<usize>()
        + LISTING_HEADER
}
