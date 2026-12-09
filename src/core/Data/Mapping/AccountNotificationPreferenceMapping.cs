using Microsoft.EntityFrameworkCore;

namespace Sufficit.Identity.Core.Data;

internal static class AccountNotificationPreferenceMapping
{
    internal static void Apply(ModelBuilder builder)
    {
        builder.Entity<Entities.AccountNotificationPreference>(b =>
        {
            b.ToTable("accountnotificationpreferences");
            b.HasKey(x => x.Id);
            b.Property(x => x.UserId)
                .HasMaxLength(IdentityDatabaseSchema.SystemUserSubjectLength)
                .IsRequired();
            b.Property(x => x.Kind)
                .HasMaxLength(IdentityDatabaseSchema.NotificationPreferenceKeyLength)
                .IsRequired();
            b.Property(x => x.Channel)
                .HasMaxLength(IdentityDatabaseSchema.NotificationPreferenceKeyLength)
                .IsRequired();
            b.Property(x => x.Enabled).IsRequired();
            b.Property(x => x.UpdatedAtUtc).HasColumnType("datetime(6)").IsRequired();
            b.HasIndex(x => new { x.UserId, x.Kind, x.Channel })
                .IsUnique()
                .HasDatabaseName("IX_accountnotificationpreferences_user_kind_channel");
            b.HasOne<Entities.ApplicationUser>()
                .WithMany()
                .HasForeignKey(x => x.UserId)
                .OnDelete(DeleteBehavior.Cascade);
            MappingHelpers.SnakeCaseColumns(b, [
                ("Id", "id"),
                ("UserId", "userid"),
                ("Kind", "kind"),
                ("Channel", "channel"),
                ("Enabled", "enabled"),
                ("UpdatedAtUtc", "updatedatutc"),
            ]);
        });
    }
}
