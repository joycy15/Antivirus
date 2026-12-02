using Microsoft.EntityFrameworkCore;

namespace Antivirus.Signatures.Database;

public sealed class SignatureDbContext : DbContext
{
    public SignatureDbContext(DbContextOptions<SignatureDbContext> options) : base(options)
    {
    }

    public DbSet<SignatureEntry> Signatures => Set<SignatureEntry>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<SignatureEntry>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasIndex(e => e.Sha256).IsUnique();
            entity.Property(e => e.Sha256).IsRequired().HasMaxLength(64);
            entity.Property(e => e.Name).IsRequired().HasMaxLength(200);
            entity.Property(e => e.Source).IsRequired().HasMaxLength(50);
        });
    }
}
