using CistaNAS.Web.Services.V8;
using CistaNAS.Web.Storage;
using Xunit;
namespace CistaNAS.StorageTests;

public sealed class V8SlotHistoryMaintenanceTests
{
    [Fact]
    public void MaintenanceIdsAreDisjointFromOrdinaryWriterIdsAndDigestBindsIntent()
    {
        Guid id=V8SlotHistoryMaintenance.NewWriterId();
        Assert.True(V8SlotHistoryMaintenance.IsWriter(id));
        Assert.False(V8SlotHistoryMaintenance.IsWriter(Guid.NewGuid()));
        Assert.False(V8SlotHistoryMaintenance.IsWriter(null));
        var body=new {old=Guid.NewGuid(),next=Guid.NewGuid(),writer=id};
        Assert.Equal(V8SlotHistoryMaintenance.Digest("postgresql",body),V8SlotHistoryMaintenance.Digest("postgresql",body));
        Assert.NotEqual(V8SlotHistoryMaintenance.Digest("postgresql",body),V8SlotHistoryMaintenance.Digest("sqlite",body));
        Assert.NotEqual(V8SlotHistoryMaintenance.Digest("postgresql",body),V8SlotHistoryMaintenance.Digest("postgresql",new{body.old,next=Guid.NewGuid(),body.writer}));
    }

    [Theory]
    [InlineData(0,0,true)] [InlineData(1,0,true)] [InlineData(1,1,true)]
    [InlineData(0,1,false)] [InlineData(2,0,false)] [InlineData(1,2,false)]
    [InlineData(2,2,false)] [InlineData(3,1,false)] [InlineData(1,3,false)]
    public async Task RestartsOnlyCompleteOrderedExactMarkerPrefixes(int firstState,int secondState,bool succeeds)
    {
        string root=Directory.CreateTempSubdirectory("v8-slot-maintenance-order-").FullName;
        try
        {
            string a=Path.Combine(root,"a"),b=Path.Combine(root,"b");Directory.CreateDirectory(a);Directory.CreateDirectory(b);
            var first=new LocalStorageProvider(a,true);var second=new LocalStorageProvider(b,true);
            byte[] old=[1,2,3],next=[4,5,6],foreign=[7,8,9];
            byte[]? Marker(int state)=>state switch{0=>old,1=>next,2=>foreign,_=>null};
            if(Marker(firstState) is { } markerA)Assert.True(await V8WriterStorageAdmission.CompareExchangeAsync(first,null,markerA,default));
            if(Marker(secondState) is { } markerB)Assert.True(await V8WriterStorageAdmission.CompareExchangeAsync(second,null,markerB,default));
            Assert.Equal(succeeds,await V8SlotHistoryMaintenance.ConvergeMarkersAsync(first,second,old,next,_=>Task.FromResult(true),default));
            Assert.Equal(succeeds?next:Marker(firstState),await V8WriterStorageAdmission.ReadAsync(first,default));
            Assert.Equal(succeeds?next:Marker(secondState),await V8WriterStorageAdmission.ReadAsync(second,default));
            if(succeeds)Assert.True(await V8SlotHistoryMaintenance.ConvergeMarkersAsync(first,second,old,next,_=>Task.FromResult(true),default));
        }
        finally{Directory.Delete(root,true);}
    }
    [Fact]
    public async Task ExactDatabaseWitnessMustBePresentBeforeEveryMarkerWrite()
    {
        string root=Directory.CreateTempSubdirectory("v8-slot-maintenance-db-").FullName;
        try
        {
            var first=new LocalStorageProvider(root,true); byte[] old=[1],next=[2];
            Assert.True(await V8WriterStorageAdmission.CompareExchangeAsync(first,null,old,default));
            int reads=0;
            Assert.False(await V8SlotHistoryMaintenance.ConvergeMarkersAsync(first,null,old,next,_=>Task.FromResult(++reads==1),default));
            Assert.Equal(old,await V8WriterStorageAdmission.ReadAsync(first,default));
        }
        finally{Directory.Delete(root,true);}
    }
}
